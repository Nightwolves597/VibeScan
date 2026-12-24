import asyncio
import json
from datetime import timedelta

from sqlalchemy import select

from app.db.models import Finding, Scan, utcnow
from app.network import carry
from app.network.job import run_network_scan
from tests.fakes import netbox as fk
from tests.network_helpers import job_context, loopback_target, seed_network_scan
from tests.seed import seed_finding, seed_scan


async def run(sf, settings, monkeypatch, box, **target_kw):
    monkeypatch.setattr(settings, "network_test_slots", box.slots_env())
    key = seed_network_scan(sf, loopback_target(box.slots(), **target_kw))
    await asyncio.wait_for(run_network_scan(key, job_context(sf, settings, key)), 60)
    with sf() as s:
        scan = s.get(Scan, key)
        assert scan.status == "done", scan.error_text
        return key, json.loads(scan.summary_json)


def rows(sf, key, rule):
    with sf() as s:
        return s.scalars(
            select(Finding).where(Finding.scan_id == key, Finding.rule_id == f"vibescan.net.{rule}")
        ).all()


async def test_triage_carries_and_rows_resolve_only_where_rechecked(
    session_factory, settings, monkeypatch, netbox, pki
):
    sf = session_factory
    redis = netbox.add(fk.redis(), plan_port=6379)
    netbox.add(fk.http_app(), plan_port=8080)
    netbox.add(fk.tls_http(pki.expired_self_signed), plan_port=443)

    first, summary = await run(sf, settings, monkeypatch, netbox)
    assert summary["carry"] == {"previous_scan_id": None, "carried": 0, "resolved": 0}
    disclosed = rows(sf, first, "version_disclosed")
    assert disclosed
    with sf() as s:
        row = s.get(Finding, disclosed[0].id)
        row.status = "false_positive"
        row.status_changed_at = utcnow()
        s.commit()

    second, summary = await run(sf, settings, monkeypatch, netbox)
    assert summary["carry"]["previous_scan_id"] == first
    assert summary["carry"]["carried"] == 1
    carried = [r for r in rows(sf, second, "version_disclosed") if r.status == "false_positive"]
    assert len(carried) == 1
    assert (
        json.loads(carried[0].evidence_json)["subject"]
        == json.loads(disclosed[0].evidence_json)["subject"]
    )

    netbox.stop(redis)
    third, summary = await run(sf, settings, monkeypatch, netbox)
    assert summary["carry"]["previous_scan_id"] == second
    (gone,) = rows(sf, second, "datastore_no_auth")
    assert gone.resolved_at is not None
    assert rows(sf, third, "datastore_no_auth") == []
    (expired,) = rows(sf, second, "tls_cert_expired")
    assert expired.resolved_at is None  # still there in the third scan: matched, not resolved

    fourth, summary = await run(sf, settings, monkeypatch, netbox, probes={"tls": False})
    assert summary["carry"]["previous_scan_id"] == third
    assert rows(sf, fourth, "tls_cert_expired") == []
    (kept,) = rows(sf, third, "tls_cert_expired")
    assert kept.resolved_at is None  # net_tls did not probe it this time


def network_row(sf, scan_id, rule, port, *, category="exposure", status="open", subject=None, **kw):
    subject = subject or f"nas.local:{port}"
    return seed_finding(
        sf,
        scan_id,
        fingerprint=f"s:{rule}:{subject}",
        category=category,
        rule_id=f"vibescan.net.{rule}",
        source_tool="network",
        status=status,
        evidence={"subject": subject, "port": port},
        **kw,
    )


def done_network_scan(sf, target_key, *, finished_minutes_ago):
    created = utcnow() - timedelta(minutes=finished_minutes_ago)
    return seed_scan(
        sf,
        None,
        kind="network",
        target={"target_key": target_key},
        created_at=created,
        finished_at=created,
    )


def test_previous_scan_is_the_latest_done_network_scan_of_the_same_target(session_factory):
    sf = session_factory
    older = done_network_scan(sf, "nas.local", finished_minutes_ago=30)
    newer = done_network_scan(sf, "nas.local", finished_minutes_ago=10)
    done_network_scan(sf, "other.local", finished_minutes_ago=5)
    seed_scan(sf, None, status="failed", kind="network", target={"target_key": "nas.local"})
    seed_scan(sf, None, kind="email", target={"target_key": "nas.local"})
    current = seed_scan(
        sf, None, status="running", kind="network", target={"target_key": "nas.local"}
    )
    with sf() as s:
        assert carry.previous_scan_id(s, current, "nas.local") == newer
        assert carry.previous_scan_id(s, newer, "nas.local") == older
        assert carry.previous_scan_id(s, current, "none.local") is None


def test_apply_copies_exact_matches_and_resolves_only_probed_ports(session_factory):
    sf = session_factory
    old = done_network_scan(sf, "nas.local", finished_minutes_ago=10)
    new = seed_scan(sf, None, status="running", kind="network", target={"target_key": "nas.local"})
    triaged_at = utcnow() - timedelta(days=2)
    kept_old = network_row(
        sf, old, "version_disclosed", 22, status="accepted_risk", status_changed_at=triaged_at
    )
    fixed_old = network_row(sf, old, "metrics_exposed", 8080, status="fixed")
    gone = network_row(sf, old, "datastore_no_auth", 6379)
    unprobed = network_row(sf, old, "tls_cert_expired", 443, category="protocols")
    partial = network_row(sf, old, "api_docs_public", 8080, category="api_auth")
    kept_new = network_row(sf, new, "version_disclosed", 22)
    fixed_new = network_row(sf, new, "metrics_exposed", 8080)
    now = utcnow()
    with sf() as s:
        result = carry.apply(
            s,
            new,
            now,
            {"exposure": "ran", "protocols": "ran", "api_auth": "partial"},
            {"net_services": {6379}, "net_tls": {8443}, "net_http": {8080}},
        )
        s.commit()
    assert result == {"previous_scan_id": old, "carried": 1, "resolved": 1}
    with sf() as s:
        assert s.get(Finding, kept_new).status == "accepted_risk"
        assert (
            s.get(Finding, kept_new).status_changed_at == s.get(Finding, kept_old).status_changed_at
        )
        assert s.get(Finding, kept_new).status_changed_at is not None
        assert s.get(Finding, fixed_new).status == "open"  # fixed is never carried
        assert s.get(Finding, gone).resolved_at is not None
        assert s.get(Finding, unprobed).resolved_at is None
        assert s.get(Finding, partial).resolved_at is None  # api_auth only partial
        assert s.get(Finding, kept_old).resolved_at is None
        assert s.get(Finding, fixed_old).resolved_at is None


def test_apply_without_a_previous_scan(session_factory):
    sf = session_factory
    new = seed_scan(sf, None, status="running", kind="network", target={"target_key": "x.local"})
    with sf() as s:
        assert carry.apply(s, new, utcnow(), {}, {}) == {
            "previous_scan_id": None,
            "carried": 0,
            "resolved": 0,
        }
        assert carry.apply(s, "missing", utcnow(), {}, {})["previous_scan_id"] is None
