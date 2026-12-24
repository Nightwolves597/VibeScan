import asyncio
import dataclasses
import json
import time
from datetime import UTC, datetime, timedelta

from sqlalchemy import select

from app import netpolicy
from app.db.models import Finding, Scan, ScanEvent
from app.db.settings_store import write_settings
from app.jobs.cancel import SHUTDOWN, CancelToken
from app.network import consoles, transport
from app.network import job as job_module
from app.network.job import (
    KILLED_TEXT,
    NET_INTERRUPTED_TEXT,
    OFF_TEXT,
    STOPPED_TEXT,
    TARGET_CHANGED_TEXT,
    run_network_scan,
)
from app.network.local import LocalView
from app.network.observations import Listener
from tests.fakes import netbox as fk
from tests.network_helpers import job_context, loopback_target, seed_network_scan


async def start(sf, settings, monkeypatch, box, **target_kw):
    monkeypatch.setattr(settings, "network_test_slots", box.slots_env())
    key = seed_network_scan(sf, loopback_target(box.slots(), **target_kw))
    token = CancelToken()
    return (
        key,
        token,
        asyncio.create_task(run_network_scan(key, job_context(sf, settings, key, cancel=token))),
    )


def row(sf, key):
    with sf() as s:
        scan = s.get(Scan, key)
        events = s.scalars(
            select(ScanEvent).where(ScanEvent.scan_id == key).order_by(ScanEvent.id)
        ).all()
        findings = s.scalars(select(Finding).where(Finding.scan_id == key)).all()
        return scan, events, findings


async def test_a_small_box_runs_end_to_end(session_factory, settings, monkeypatch, netbox, pki):
    netbox.add(fk.redis(), plan_port=6379)
    netbox.add(fk.http_app(), plan_port=8080)
    netbox.add(fk.tls_http(pki.expired_self_signed), plan_port=443)
    key, _, task = await start(session_factory, settings, monkeypatch, netbox)
    await asyncio.wait_for(task, 60)
    scan, events, findings = row(session_factory, key)
    assert (scan.status, scan.progress_pct, scan.phase) == ("done", 100, "done")
    plain = [e.phase for e in events if e.type is None]
    assert (
        plain.index("net_ports")
        < plain.index("net_services")
        < plain.index("net_http")
        < plain.index("net_tls")
    )
    pcts = [e.progress_pct for e in events if e.progress_pct is not None]
    assert pcts == sorted(pcts) and pcts.count(100) == 1
    assert {f.source_tool for f in findings} == {"network"} and {f.file for f in findings} == {None}
    # R67 keys a row by (source_tool, rule_id, subject); two rules on one port share the
    # port's subject (plan decision 4), so the pair is what must be unique.
    keys = [(f.rule_id, json.loads(f.evidence_json)["subject"]) for f in findings]
    assert len(keys) == len(set(keys))
    summary, doc = json.loads(scan.summary_json), json.loads(scan.network_json)
    assert (
        summary["coverage"]["dos"] == "n/a"
        and summary["coverage_reasons"]["dos"] == "not_applicable"
    )
    assert summary["network"]["open_ports"] == 3 and summary["network"]["worst_tls_grade"] == "F"
    assert doc["egress"]["rows"] == doc["egress"]["connections"] + doc["egress"]["dns_lookups"]
    assert len([e for e in events if e.type == "egress"]) == doc["egress"]["rows"]
    ports_end = [e.message for e in events if e.type is None and e.message.startswith("Ports:")]
    assert len(ports_end) == 1 and ports_end[0].endswith(" connections · limit 400")
    assert "Checking ports on 127.0.0.1" in [e.message for e in events]
    diagnostics = json.loads(scan.diagnostics_json)["network"]
    assert set(diagnostics) == {"egress", "timings", "local_tls"}
    assert summary["incomplete"] is False and summary["grade"] is not None
    assert events[-1].message.startswith("Network check finished: ")


async def test_cancel_mid_services_closes_every_socket_within_two_seconds(
    session_factory, settings, monkeypatch, netbox
):
    quiet = [netbox.add(fk.silent(), plan_port=p) for p in (21, 22, 25, 110, 143)]
    key, token, task = await start(session_factory, settings, monkeypatch, netbox)
    while not any(q.open_now for q in quiet):
        await asyncio.sleep(0.02)
    t0 = time.monotonic()
    token.set()
    await asyncio.wait_for(task, 2.0)
    await asyncio.sleep(0.1)
    assert time.monotonic() - t0 < 2.0 and sum(q.open_now for q in quiet) == 0
    scan, events, findings = row(session_factory, key)
    assert (scan.status, findings, events[-1].message) == ("cancelled", [], STOPPED_TEXT)


async def test_kill_switch_and_shutdown(session_factory, settings, monkeypatch, netbox):
    netbox.add(fk.silent(), plan_port=22)
    key, token, task = await start(session_factory, settings, monkeypatch, netbox)
    await asyncio.sleep(0.3)
    netpolicy.kill_all("disabled", kind="network")
    await asyncio.wait_for(task, 2.0)
    assert row(session_factory, key)[1][-1].message == KILLED_TEXT
    key, token, task = await start(session_factory, settings, monkeypatch, netbox)
    await asyncio.sleep(0.3)
    token.set(SHUTDOWN)
    await asyncio.wait_for(task, 2.0)
    scan = row(session_factory, key)[0]
    assert (scan.status, scan.error_text) == ("failed", NET_INTERRUPTED_TEXT)


async def test_a_scan_cancelled_while_queued_is_left_alone(session_factory, settings, netbox):
    key = seed_network_scan(session_factory, loopback_target({}), status="cancelled")
    await run_network_scan(key, job_context(session_factory, settings, key))
    scan, events, _ = row(session_factory, key)
    assert (scan.status, scan.started_at, events) == ("cancelled", None, [])


async def test_network_turned_off_at_job_start(session_factory, settings, monkeypatch, netbox):
    netbox.add(fk.redis(), plan_port=6379)
    write_settings(session_factory, {"network_enabled": False})
    key, _, task = await start(session_factory, settings, monkeypatch, netbox)
    await asyncio.wait_for(task, 10)
    scan, events, findings = row(session_factory, key)
    assert (scan.status, scan.error_text) == ("failed", OFF_TEXT)
    assert OFF_TEXT == "Network checks are turned off in Settings"
    assert events[-1].level == "error" and "Settings → Network checks" in events[-1].message
    assert findings == [] and not [e for e in events if e.type == "egress"]


async def test_time_limit_finishes_with_partial_coverage(
    session_factory, settings, monkeypatch, netbox
):
    monkeypatch.setitem(
        netpolicy.NETWORK_CAPS,
        "loopback",
        dataclasses.replace(netpolicy.NETWORK_CAPS["loopback"], wall_s=1.0),
    )
    for p in (21, 22, 25, 110, 143):
        netbox.add(fk.silent(), plan_port=p)
    key, _, task = await start(session_factory, settings, monkeypatch, netbox)
    await asyncio.wait_for(task, 10)
    scan, events, _ = row(session_factory, key)
    assert scan.status == "done"
    warns = [e.message for e in events if e.type is None and e.level == "warn"]
    assert warns == ["Time limit reached; the remaining checks were skipped"]
    summary = json.loads(scan.summary_json)
    assert summary["coverage"]["protocols"] == "partial"
    assert summary["coverage_reasons"]["protocols"] == "time_limit"
    assert summary["coverage"]["exposure"] == "ran"


def host_target(host, ip, scope, *, age_s=0):
    resolved = datetime.now(UTC) - timedelta(seconds=age_s)
    return {
        "mode": "host",
        "label": host,
        "host": host,
        "target_key": host,
        "ip": ip,
        "ips": [ip],
        "scope": scope,
        "resolved_at": resolved.strftime("%Y-%m-%dT%H:%M:%SZ"),
        "probes": {"banners": True, "http": True, "tls": True, "rate_limit": False},
        "custom_ports": [],
    }


def nothing_answers(monkeypatch):
    dialled = []

    async def opener(ip, port, **_kwargs):
        dialled.append(ip)
        raise TimeoutError

    monkeypatch.setattr(transport, "OPEN_CONNECTION", opener)
    return dialled


async def test_nothing_answering_is_not_graded(session_factory, settings, monkeypatch):
    dialled = nothing_answers(monkeypatch)
    key = seed_network_scan(session_factory, host_target("10.0.0.5", "10.0.0.5", "private"))
    await asyncio.wait_for(run_network_scan(key, job_context(session_factory, settings, key)), 30)
    scan, _, findings = row(session_factory, key)
    assert scan.status == "done" and findings == []
    assert set(dialled) == {"10.0.0.5"}
    summary = json.loads(scan.summary_json)
    for category in ("exposure", "protocols", "api_auth", "rate_limit"):
        assert summary["coverage"][category] == "skipped"
        assert summary["coverage_reasons"][category] == "target_unreachable"
    assert summary["coverage"]["dos"] == "n/a"
    assert summary["incomplete"] is True and summary["grade"] is None
    assert json.loads(scan.network_json)["targets"][0]["counts"]["filtered"] == 57


async def test_a_stale_pin_is_resolved_again(session_factory, settings, monkeypatch, resolver):
    dialled = nothing_answers(monkeypatch)
    sf = session_factory
    resolver["nas.test"] = ["203.0.113.9"]
    key = seed_network_scan(sf, host_target("nas.test", "10.0.0.5", "private", age_s=16 * 60))
    await asyncio.wait_for(run_network_scan(key, job_context(sf, settings, key)), 30)
    scan, events, _ = row(sf, key)
    expected = TARGET_CHANGED_TEXT.format(host="nas.test", old="10.0.0.5", new="203.0.113.9")
    assert (scan.status, scan.error_text) == ("failed", expected)
    assert json.loads(scan.diagnostics_json)["network"]["error"] == "target_changed"
    assert dialled == []
    assert [e.message for e in events if e.type == "egress"][0].startswith("resolve nas.test")

    resolver["nas.test"] = ["10.0.0.9"]
    key = seed_network_scan(sf, host_target("nas.test", "10.0.0.5", "private", age_s=16 * 60))
    await asyncio.wait_for(run_network_scan(key, job_context(sf, settings, key)), 30)
    scan, events, _ = row(sf, key)
    assert scan.status == "done"
    moved = [
        e for e in events if e.type is None and "10.0.0.5" in e.message and "10.0.0.9" in e.message
    ]
    assert len(moved) == 1 and moved[0].level == "info"
    assert set(dialled) == {"10.0.0.9"}
    assert json.loads(scan.target_json)["ip"] == "10.0.0.9"


async def test_a_fresh_pin_is_not_resolved_again(session_factory, settings, monkeypatch, resolver):
    dialled = nothing_answers(monkeypatch)
    key = seed_network_scan(
        session_factory, host_target("nas.test", "10.0.0.5", "private", age_s=60)
    )
    await asyncio.wait_for(run_network_scan(key, job_context(session_factory, settings, key)), 30)
    scan, events, _ = row(session_factory, key)
    assert scan.status == "done" and set(dialled) == {"10.0.0.5"}
    assert not [e for e in events if e.phase == "net_resolve"]


async def test_long_paths_persist_under_the_subject_limit(
    session_factory, settings, monkeypatch, netbox
):
    long_path = "/.env" + "x" * 395
    monkeypatch.setattr(consoles, "TIER_A", (*consoles.TIER_A, long_path))
    monkeypatch.setitem(consoles.FINGERPRINTS, long_path, consoles.FINGERPRINTS["/.env"])
    body = b"APP_NAME=x\nJWT_SECRET=a\nDATABASE_URL=b\nAPI_KEY=c\n"
    netbox.add(
        fk.http_routes({"/": (200, {"Content-Type": "text/html"}, b"<title>x</title>"),
                        long_path: (200, {"Content-Type": "text/plain"}, body)}),
        plan_port=8080,
    )  # fmt: skip
    key, _, task = await start(session_factory, settings, monkeypatch, netbox)
    await asyncio.wait_for(task, 60)
    scan, _, findings = row(session_factory, key)
    assert scan.status == "done", scan.error_text
    subjects = [json.loads(f.evidence_json)["subject"] for f in findings]
    assert subjects and all(len(s) <= 300 for s in subjects)
    assert any(len(s) == 300 for s in subjects)


async def test_a_moved_public_server_must_still_be_allowed(
    session_factory, settings, monkeypatch, resolver
):
    dialled = nothing_answers(monkeypatch)
    sf = session_factory
    write_settings(sf, {"network_allowlist": ["198.51.100.7"]})
    resolver["shop.example.org"] = ["198.51.100.8"]
    target = host_target("shop.example.org", "198.51.100.7", "public", age_s=16 * 60)
    key = seed_network_scan(sf, target)
    await asyncio.wait_for(run_network_scan(key, job_context(sf, settings, key)), 30)
    scan = row(sf, key)[0]
    assert scan.status == "failed" and dialled == []
    assert scan.error_text == TARGET_CHANGED_TEXT.format(
        host="shop.example.org", old="198.51.100.7", new="198.51.100.8"
    )


async def test_this_computer_lists_its_listeners_first(
    session_factory, settings, monkeypatch, netbox
):
    redis = netbox.add(fk.redis(), plan_port=6379)
    view = LocalView(
        (), (Listener("127.0.0.1", redis.port, 42, "redis-server", "loopback"),), "psutil"
    )
    monkeypatch.setattr(job_module, "local_view", lambda _settings: view)
    target = {
        "mode": "this_machine",
        "label": "This computer",
        "host": None,
        "target_key": "this_machine",
        "ip": "127.0.0.1",
        "ips": ["127.0.0.1"],
        "scope": "loopback",
        "resolved_at": None,
        "probes": {"banners": True, "http": True, "tls": True, "rate_limit": False},
        "custom_ports": [],
    }
    key = seed_network_scan(session_factory, target)
    await asyncio.wait_for(run_network_scan(key, job_context(session_factory, settings, key)), 30)
    scan, events, findings = row(session_factory, key)
    assert scan.status == "done", scan.error_text
    plain = [(e.phase, e.message) for e in events if e.type is None]
    assert plain[0] == ("net_listeners", "Listing what listens on this computer")
    assert ("net_ports", "Checking ports on this computer") in plain
    assert "vibescan.net.listeners_loopback" in {f.rule_id for f in findings}
    doc = json.loads(scan.network_json)
    assert doc["listeners_source"] == "psutil"
    assert [p["port"] for p in doc["targets"][0]["ports"]] == [redis.port]


async def test_switching_off_while_listing_listeners_stops_before_any_probe(
    session_factory, settings, monkeypatch, netbox
):
    """Spec §3.5: kill_all finds no session between sessions; the main session re-reads."""
    redis = netbox.add(fk.redis(), plan_port=6379)
    view = LocalView(
        (), (Listener("127.0.0.1", redis.port, 42, "redis-server", "loopback"),), "psutil"
    )

    def switched_off_meanwhile(_settings):
        write_settings(session_factory, {"network_enabled": False})
        return view

    monkeypatch.setattr(job_module, "local_view", switched_off_meanwhile)
    target = {
        "mode": "this_machine",
        "label": "This computer",
        "host": None,
        "target_key": "this_machine",
        "ip": "127.0.0.1",
        "ips": ["127.0.0.1"],
        "scope": "loopback",
        "resolved_at": None,
        "probes": {"banners": True, "http": True, "tls": True, "rate_limit": False},
        "custom_ports": [],
    }
    key = seed_network_scan(session_factory, target)
    await asyncio.wait_for(run_network_scan(key, job_context(session_factory, settings, key)), 30)
    scan, events, findings = row(session_factory, key)
    assert (scan.status, events[-1].message, findings) == ("cancelled", KILLED_TEXT, [])
    assert not [e for e in events if e.type == "egress"]
    assert redis.conns == []


async def test_switching_off_before_the_resolve_session_stops_the_lookup(
    session_factory, settings, monkeypatch, resolver
):
    dialled = nothing_answers(monkeypatch)
    sf = session_factory
    resolver["nas.test"] = ["10.0.0.5"]
    reads = []
    real_read = job_module.read_settings

    def off_after_the_start_check(factory):
        reads.append(1)
        stored = real_read(factory)
        return stored if len(reads) == 1 else {**stored, "network_enabled": False}

    monkeypatch.setattr(job_module, "read_settings", off_after_the_start_check)
    key = seed_network_scan(sf, host_target("nas.test", "10.0.0.5", "private", age_s=16 * 60))
    await asyncio.wait_for(run_network_scan(key, job_context(sf, settings, key)), 30)
    scan, events, findings = row(sf, key)
    assert (scan.status, events[-1].message, findings) == ("cancelled", KILLED_TEXT, [])
    assert not [e for e in events if e.type == "egress"] and dialled == []


async def test_an_http_budget_cut_does_not_skip_tls_or_the_rate_limit_probe(
    session_factory, settings, monkeypatch, netbox, pki
):
    # Spec §3.3: a cap stops opening connections *for that phase*. The HTTP phase keeps a
    # reserve for its later paths, so two web services under a small HTTP cap cut their path
    # lists (`partial`/`cap_reached`) while connections and handshakes are left: TLS and the
    # rate-limit probe still run (found by the M5-B14 vulnerable-box acceptance run).
    monkeypatch.setitem(
        netpolicy.NETWORK_CAPS,
        "loopback",
        dataclasses.replace(netpolicy.NETWORK_CAPS["loopback"], max_http=70),
    )
    netbox.add(fk.http_limited(limit=3), plan_port=80)
    netbox.add(fk.tls_http(pki.expired_self_signed), plan_port=443)
    key, _, task = await start(
        session_factory, settings, monkeypatch, netbox, probes={"rate_limit": True}
    )
    await asyncio.wait_for(task, 60)
    scan, events, findings = row(session_factory, key)
    assert scan.status == "done"
    summary, doc = json.loads(scan.summary_json), json.loads(scan.network_json)
    assert summary["coverage_reasons"]["api_auth"] == "cap_reached"
    assert summary["network"]["worst_tls_grade"] == "F"
    assert doc["rate_limit"]["outcome"] == "limited"
    assert {"net_tls", "net_ratelimit"} <= set(doc["timings"])
    warns = [e.message for e in events if e.type is None and e.level == "warn"]
    assert warns == ["Connection limit reached; the remaining checks were skipped"]
    rules = {f.rule_id.removeprefix("vibescan.net.") for f in findings}
    assert {"tls_cert_expired", "rate_limit_present"} <= rules
