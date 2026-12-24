import dataclasses
from datetime import UTC, datetime

import pytest

from app.netpolicy import NETWORK_CAPS
from app.network import tls_check
from app.network.observations import Probes
from app.network.tcp_scan import new_obs
from app.network.tls_check import (
    LocalTls,
    assess_port,
    cert_facts,
    local_tls,
    name_matches,
    run_tls,
)
from tests.fakes import netbox as fk
from tests.network_helpers import make_plan, transport_for


@pytest.fixture(autouse=True)
def trust_the_fake_ca(pki, monkeypatch):
    monkeypatch.setattr(tls_check, "EXTRA_CA_PEM", pki.ca_pem)


async def assess(box, pair, *, sni="localhost", **server):
    fake = box.add(fk.tls_http(pair, **server), plan_port=443)
    plan = make_plan(box.slots(), host=sni)
    async with transport_for(plan) as t:
        o = await assess_port(
            t, "127.0.0.1", fake.port, sni=sni, name=sni or "127.0.0.1", missing_hsts=False
        )
        return o, t, fake


def mark(base):
    return base + ("?" if not (local_tls().legacy_versions and local_tls().weak_ciphers) else "")


async def test_a_modern_valid_endpoint(netbox, pki):
    o, t, _ = await assess(netbox, pki.valid)
    assert (o.cert.trusted, o.cert.name_ok, o.cert.self_signed) == (True, True, False)
    assert (o.versions["tls1_3"], o.versions["tls1_2"], o.weak["static_rsa"]) == (
        "offered",
        "offered",
        "not_offered",
    )
    assert o.grade == mark("A") and t.ledger.totals.handshakes <= 8


@pytest.mark.parametrize(
    ("pair", "expected", "check"),
    [
        ("self_signed", "C", lambda c: c.self_signed and c.trusted is False),
        ("expired_self_signed", "F", lambda c: c.days_left < 0),
        ("expiring_7d", "B", lambda c: 6 <= c.days_left <= 7 and c.trusted),
        ("wrong_host", "C", lambda c: c.name_ok is False and c.trusted),
        ("rsa1024", "C", lambda c: c.key == "RSA 1024"),
    ],
)
async def test_certificate_problems(netbox, pki, pair, expected, check):
    o, _, _ = await assess(netbox, getattr(pki, pair))
    assert check(o.cert) and o.grade.rstrip("?") == expected


async def test_sha1_signature_if_the_library_could_make_one(netbox, pki):
    if pki.sha1 is None:
        pytest.skip("cryptography refused to sign with SHA-1 on this machine")
    o, _, _ = await assess(netbox, pki.sha1)
    assert o.cert.sig_hash == "sha1" and o.grade.rstrip("?") == "C"


async def test_tls12_only_server(netbox, pki):
    import ssl

    o, _, _ = await assess(netbox, pki.valid, max_version=ssl.TLSVersion.TLSv1_2)
    assert o.versions["tls1_3"] == "not_offered" and o.grade.rstrip("?") == "B"


async def test_legacy_versions_offered_or_unavailable_never_a_false_pass(netbox, pki):
    import ssl

    # "ALL" alone would also accept anonymous (aNULL) suites, which row 7 offers: that is F.
    o, _, _ = await assess(
        netbox, pki.valid, min_version=ssl.TLSVersion.TLSv1, ciphers="ALL:!aNULL"
    )
    if local_tls().legacy_versions:
        assert o.versions["tls1_0"] == "offered" and o.grade.rstrip("?") == "C"
    else:
        assert o.versions["tls1_0"] == "unavailable" and o.limited


async def test_an_anonymous_cipher_server_is_graded_f(netbox, pki):
    import ssl

    o, _, _ = await assess(netbox, pki.valid, min_version=ssl.TLSVersion.TLSv1, ciphers="ALL")
    if local_tls().weak_ciphers:
        assert o.weak["broken"] == "offered" and o.grade.rstrip("?") == "F"
    else:
        assert o.weak["broken"] == "unavailable" and o.limited


async def test_a_machine_that_cannot_offer_legacy_tls_reports_unavailable(netbox, pki, monkeypatch):
    monkeypatch.setattr(tls_check, "local_tls", lambda: LocalTls(False, False))
    o, t, _ = await assess(netbox, pki.valid)
    assert {o.versions["tls1_1"], o.versions["tls1_0"], o.weak["broken"], o.weak["static_rsa"]} == {
        "unavailable"
    }
    assert o.limited and o.grade == "A?" and t.ledger.totals.handshakes == 4


async def test_sni_required_endpoint(netbox, pki):
    named, _, fake = await assess(netbox, pki.valid, require_sni=True)
    assert named.grade != "?" and "localhost" in fake.server_names
    netbox.stop(fake)
    bare, _, _ = await assess(netbox, pki.valid, sni=None, require_sni=True)
    assert (bare.grade, bare.error) == ("?", "handshake_failed")
    assert set(bare.versions.values()) == {"not_tested"}


async def test_an_ip_target_matches_the_ip_san_without_sni(netbox, pki):
    o, _, fake = await assess(netbox, pki.valid, sni=None)
    assert fake.server_names and set(fake.server_names) == {None}
    assert (o.cert.trusted, o.cert.name_ok) == (True, True)


async def test_rows_report_negotiated_version_and_close_without_sending(netbox, pki):
    o, t, fake = await assess(netbox, pki.valid)
    assert o.negotiated["version"] == "TLSv1.3" and o.negotiated["cipher"]
    assert fake.requests == [] and fake.violations == []
    assert t.ledger.totals.handshakes == t.ledger.totals.connections


def plan_with_open_tls_ports(box, pki, *ports, caps=None, probes=None):
    for port in ports:
        box.add(fk.tls_http(pki.valid), plan_port=port)
    plan = make_plan(
        box.slots(), host="localhost", caps=caps, **({"probes": probes} if probes else {})
    )
    obs = new_obs(plan)
    for port in obs.targets["127.0.0.1"].ports.values():
        port.state = "open"
    return plan, obs


async def test_run_tls_marks_partial_when_limited(netbox, pki, monkeypatch):
    monkeypatch.setattr(tls_check, "local_tls", lambda: LocalTls(False, False))
    plan, obs = plan_with_open_tls_ports(netbox, pki, 443)
    async with transport_for(plan) as t:
        result = await run_tls(t, plan, obs)
    assert (result.status, result.reason, result.done, result.total) == (
        "partial",
        "tls_probe_limited",
        1,
        1,
    )
    port = obs.targets["127.0.0.1"].ports[443]
    assert port.tls.grade == "A?" and port.tls.limited and "net_tls" in port.probed


async def test_run_tls_skips_when_off(netbox, pki):
    plan, obs = plan_with_open_tls_ports(netbox, pki, 443, probes=Probes(tls=False))
    async with transport_for(plan) as t:
        result = await run_tls(t, plan, obs)
        assert t.ledger.totals.connections == 0
    assert (result.status, result.reason) == ("skipped", "probe_off")
    assert obs.targets["127.0.0.1"].ports[443].tls is None


async def test_run_tls_stops_before_a_port_that_would_pass_the_cap(netbox, pki):
    caps = dataclasses.replace(NETWORK_CAPS["loopback"], max_tls=8)
    plan, obs = plan_with_open_tls_ports(netbox, pki, 443, 8443, caps=caps)
    async with transport_for(plan) as t:
        result = await run_tls(t, plan, obs)
        assert t.ledger.totals.handshakes <= 8
    ports = obs.targets["127.0.0.1"].ports
    graded = [p for p in (ports[443], ports[8443]) if p.tls.grade != "?"]
    capped = [p for p in (ports[443], ports[8443]) if p.tls.grade == "?"]
    assert len(graded) == 1 and len(capped) == 1
    assert capped[0].tls.error == "cap_reached" and "net_tls" not in capped[0].probed
    assert (result.status, result.reason, result.done, result.total) == (
        "partial",
        "cap_reached",
        1,
        2,
    )


async def test_run_tls_leaves_closed_and_plain_ports_alone(netbox, pki):
    plan, obs = plan_with_open_tls_ports(netbox, pki, 443)
    obs.targets["127.0.0.1"].ports[443].state = "closed"
    async with transport_for(plan) as t:
        result = await run_tls(t, plan, obs)
        assert t.ledger.totals.connections == 0
    assert (result.status, result.total) == ("ran", 0)


def test_cert_facts_of_the_valid_leaf(pki):
    facts = cert_facts(pki.valid.der, now=datetime.now(UTC))
    assert (facts.subject, facts.issuer, facts.key, facts.key_bits, facts.sig_hash) == (
        "localhost",
        "VibeScan Test CA",
        "RSA 2048",
        2048,
        "sha256",
    )
    assert facts.sans == ["localhost", "127.0.0.1"] and not facts.self_signed
    assert facts.not_after.endswith("Z") and 88 <= facts.days_left <= 90
    assert facts.trusted is None and facts.name_ok is None


def test_cert_facts_of_garbage_is_none():
    assert cert_facts(b"not a certificate", now=datetime.now(UTC)) is None


def test_cert_facts_spots_a_self_signed_leaf(pki):
    assert cert_facts(pki.self_signed.der, now=datetime.now(UTC)).self_signed is True


@pytest.mark.parametrize(
    ("sans", "name", "expected"),
    [
        (["localhost", "127.0.0.1"], "localhost", True),
        (["localhost", "127.0.0.1"], "LOCALHOST", True),
        (["localhost", "127.0.0.1"], "127.0.0.1", True),
        (["localhost"], "127.0.0.1", False),
        (["*.example.test"], "nas.example.test", True),
        (["*.example.test"], "a.nas.example.test", False),
        (["*.example.test"], "example.test", False),
        (["*.example.test"], "10.0.0.1", False),
        (["other.test"], "localhost", False),
    ],
)
def test_name_matches(pki, sans, name, expected):
    facts = dataclasses.replace(cert_facts(pki.valid.der, now=datetime.now(UTC)), sans=sans)
    assert name_matches(facts, name) is expected
