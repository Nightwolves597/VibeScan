import json

import pytest

from app.findings.coverage import NETWORK_REASON_CODES
from app.network.observations import (
    CertFacts,
    HttpObs,
    HttpPath,
    PhaseResult,
    PortObs,
    Probes,
    RateLimitObs,
    ScanObs,
    TargetObs,
    TlsObs,
)
from app.network.summary import (
    NETWORK_JSON_MAX,
    PHASES,
    network_counts,
    network_coverage,
    network_document,
    public_target,
    result_shape,
)
from app.network.tls_check import LocalTls
from app.network.transport import EgressTotals
from tests.network_helpers import make_plan

RAN = PhaseResult("ran", None, 1, 1)
CATEGORIES = ("exposure", "protocols", "api_auth", "rate_limit", "dos")


def results(**overrides):
    base = {
        "net_ports": RAN,
        "net_services": RAN,
        "net_http": RAN,
        "net_tls": RAN,
        "net_ratelimit": PhaseResult("skipped", "probe_off"),
    }
    base.update(overrides)
    return base


def one_open_obs():
    return ScanObs({"127.0.0.1": TargetObs("127.0.0.1", "box", {22: PortObs(22, 22, "open")})})


DEFAULT = Probes()


def cover(res, probes=DEFAULT):
    coverage, reasons = network_coverage(res, one_open_obs(), probes)
    assert set(coverage) == set(CATEGORIES)
    assert set(reasons.values()) <= set(NETWORK_REASON_CODES)
    assert all(coverage[c] != "ran" for c in reasons)
    return coverage, reasons


def test_phases_are_the_spec_bands():
    assert PHASES == (
        ("net_resolve", 0, 3),
        ("net_listeners", 3, 6),
        ("net_ports", 6, 40),
        ("net_services", 40, 55),
        ("net_http", 55, 75),
        ("net_tls", 75, 90),
        ("net_ratelimit", 90, 95),
        ("summary", 95, 99),
    )
    assert NETWORK_JSON_MAX == 256 * 1024


def test_everything_ran():
    coverage, reasons = cover(results(net_ratelimit=RAN), Probes(rate_limit=True))
    assert coverage == {
        "exposure": "ran",
        "protocols": "ran",
        "api_auth": "ran",
        "rate_limit": "ran",
        "dos": "n/a",
    }
    assert reasons == {"dos": "not_applicable"}


@pytest.mark.parametrize("reason", ["cap_reached", "time_limit"])
def test_exposure_partial(reason):
    coverage, reasons = cover(results(net_ports=PhaseResult("partial", reason)))
    assert (coverage["exposure"], reasons["exposure"]) == ("partial", reason)


def test_target_unreachable_skips_every_category_but_dos():
    unreachable = PhaseResult("skipped", "target_unreachable")
    coverage, reasons = cover(
        results(
            net_ports=unreachable,
            net_services=unreachable,
            net_http=unreachable,
            net_tls=unreachable,
            net_ratelimit=unreachable,
        ),
        Probes(rate_limit=True),
    )
    for category in CATEGORIES[:-1]:
        assert (coverage[category], reasons[category]) == ("skipped", "target_unreachable")
    assert (coverage["dos"], reasons["dos"]) == ("n/a", "not_applicable")


@pytest.mark.parametrize(
    ("services", "tls", "expected"),
    [
        (PhaseResult("partial", "time_limit"), RAN, ("partial", "time_limit")),
        (RAN, PhaseResult("partial", "cap_reached"), ("partial", "cap_reached")),
        (RAN, PhaseResult("partial", "tls_probe_limited"), ("partial", "tls_probe_limited")),
        (RAN, PhaseResult("partial", "time_limit"), ("partial", "time_limit")),
    ],
)
def test_protocols_partial(services, tls, expected):
    coverage, reasons = cover(results(net_services=services, net_tls=tls))
    assert (coverage["protocols"], reasons["protocols"]) == expected


def test_protocols_with_both_probes_off_is_skipped_and_with_one_off_is_partial():
    off = PhaseResult("skipped", "probe_off")
    coverage, reasons = cover(
        results(net_services=off, net_tls=off), Probes(banners=False, tls=False)
    )
    assert (coverage["protocols"], reasons["protocols"]) == ("skipped", "probe_off")
    coverage, reasons = cover(results(net_tls=off), Probes(tls=False))
    assert (coverage["protocols"], reasons["protocols"]) == ("partial", "probe_off")


@pytest.mark.parametrize(
    ("http", "expected"),
    [
        (PhaseResult("partial", "cap_reached"), ("partial", "cap_reached")),
        (PhaseResult("partial", "time_limit"), ("partial", "time_limit")),
        (PhaseResult("skipped", "probe_off"), ("skipped", "probe_off")),
        (PhaseResult("skipped", "no_http_service"), ("skipped", "no_http_service")),
    ],
)
def test_api_auth(http, expected):
    probes = Probes(http=http.reason != "probe_off")
    coverage, reasons = cover(results(net_http=http), probes)
    assert (coverage["api_auth"], reasons["api_auth"]) == expected


@pytest.mark.parametrize(
    ("ratelimit", "expected"),
    [
        (PhaseResult("partial", "server_errors"), ("partial", "server_errors")),
        (PhaseResult("partial", "time_limit"), ("partial", "time_limit")),
        (PhaseResult("skipped", "no_http_service"), ("skipped", "no_http_service")),
        (PhaseResult("skipped", "no_login_page"), ("skipped", "no_login_page")),
    ],
)
def test_rate_limit(ratelimit, expected):
    coverage, reasons = cover(results(net_ratelimit=ratelimit), Probes(rate_limit=True))
    assert (coverage["rate_limit"], reasons["rate_limit"]) == expected


def test_rate_limit_not_requested_or_without_http_is_probe_off():
    coverage, reasons = cover(results())
    assert (coverage["rate_limit"], reasons["rate_limit"]) == ("skipped", "probe_off")
    coverage, reasons = cover(
        results(
            net_http=PhaseResult("skipped", "probe_off"),
            net_ratelimit=PhaseResult("skipped", "no_http_service"),
        ),
        Probes(http=False, rate_limit=True),
    )
    assert (coverage["rate_limit"], reasons["rate_limit"]) == ("skipped", "probe_off")


def test_a_missing_phase_result_never_reads_as_ran():
    coverage, _ = cover({"net_ports": RAN})
    assert coverage["exposure"] == "ran"
    assert coverage["protocols"] != "ran" and coverage["api_auth"] != "ran"


def test_public_target_drops_internal_keys_and_adds_rate_limit():
    target = {
        "mode": "host",
        "label": "nas.local",
        "host": "nas.local",
        "target_key": "nas.local",
        "ip": "192.168.1.20",
        "ips": ["192.168.1.20", "fd00::5"],
        "scope": "private",
        "resolved_at": "2026-11-05T10:00:00Z",
        "probes": {"banners": True, "http": True, "tls": True, "rate_limit": True},
        "custom_ports": [7000],
    }
    assert public_target(target) == {
        "mode": "host",
        "label": "nas.local",
        "host": "nas.local",
        "target_key": "nas.local",
        "ip": "192.168.1.20",
        "scope": "private",
        "rate_limit": True,
    }
    assert public_target({"mode": "this_machine"})["rate_limit"] is False
    assert "ips" not in public_target({"ips": [], "probes": "odd"})


def test_result_shape():
    assert result_shape({}) is None
    assert result_shape({"network": "odd"}) is None
    counts = {"targets": 1, "open_ports": 3}
    assert result_shape({"network": counts, "grade": "B"}) == counts


def tls_obs(grade):
    cert = CertFacts(
        "box", "box", ["box"], "01", "2026-01-01T00:00:00Z", "2027-01-01T00:00:00Z",
        30, "RSA 2048", 2048, "sha256", True, False, True,
    )  # fmt: skip
    return TlsObs(
        grade,
        {
            "tls1_3": "offered",
            "tls1_2": "offered",
            "tls1_1": "unavailable",
            "tls1_0": "unavailable",
        },
        {"version": "TLSv1.3", "cipher": "TLS_AES_256_GCM_SHA384"},
        {"broken": "not_offered", "static_rsa": "not_offered"},
        cert,
        None,
        True,
    )


def sample_obs():
    paths = [
        HttpPath("/admin", "GET", 200, "exposed", "<1k", "Admin", "admin_page"),
        HttpPath("/.env", "GET", 200, "exposed", "<1k", None, "dotenv"),
        HttpPath("/docs", "GET", 404, "absent", "<1k"),
    ]
    http = HttpObs("http", 200, "nginx", None, False, "Shop", True, None, None, paths, None)
    ports = {
        22: PortObs(22, 50022, "open", 3, "ssh", "OpenSSH", "9.6", "SSH-2.0-OpenSSH_9.6"),
        80: PortObs(80, 50080, "open", 2, "http", http=http),
        443: PortObs(443, 50443, "open", 2, "https", tls=tls_obs("F?")),
        8443: PortObs(8443, 58443, "open", 2, "https", tls=tls_obs("B")),
        3306: PortObs(3306, 53306, "closed"),
        5432: PortObs(5432, 55432, "filtered"),
        6379: PortObs(6379, 56379, "skipped"),
        7000: PortObs(7000, 57000, "closed", custom=True),
    }
    return ScanObs(
        {"127.0.0.1": TargetObs("127.0.0.1", "box", ports)},
        rate_limit=RateLimitObs(
            "127.0.0.1", 50080, "http", "/login", "limited", 6, [200] * 5 + [429], 6, [], None
        ),
    )


def test_network_counts():
    assert network_counts(sample_obs()) == {
        "targets": 1,
        "open_ports": 4,
        "services": 4,
        "http_services": 1,
        "tls_ports": 2,
        "worst_tls_grade": "F",
        "exposed_consoles": 1,
    }
    empty = network_counts(ScanObs({"10.0.0.5": TargetObs("10.0.0.5", "x", {})}))
    assert (empty["open_ports"], empty["worst_tls_grade"]) == (0, None)


def test_network_document_shape():
    plan = make_plan({22: 50022}, custom={7000: 57000})
    totals = EgressTotals(rows=12, connections=11, dns_lookups=1)
    doc = network_document(plan, sample_obs(), totals, {"net_ports": 0.5}, LocalTls(True, False))
    assert doc["version"] == 1
    assert doc["target"] == {
        "mode": "host",
        "label": "127.0.0.1",
        "host": None,
        "ip": "127.0.0.1",
        "scope": "loopback",
    }
    assert doc["probes"] == {"banners": True, "http": True, "tls": True, "rate_limit": False}
    assert doc["custom_ports"] == [7000]
    assert doc["caps"] == {
        "concurrency": 8, "connections": 400, "http": 150, "tls": 32, "wall_s": 180.0
    }  # fmt: skip
    assert doc["local_tls"] == {"legacy_versions": True, "weak_ciphers": False}
    assert doc["egress"]["rows"] == 12 and doc["egress"]["connections"] == 11
    assert doc["timings"] == {"net_ports": 0.5}
    assert doc["rate_limit"] == {
        "path": "/login",
        "outcome": "limited",
        "requests": 6,
        "first_429_at": 6,
        "headers": [],
    }
    (target,) = doc["targets"]
    assert target["counts"] == {"open": 4, "closed": 2, "filtered": 1}
    assert [p["port"] for p in target["ports"]] == [22, 80, 443, 7000, 8443]
    by_port = {p["port"]: p for p in target["ports"]}
    assert by_port[22]["banner"] == "SSH-2.0-OpenSSH_9.6" and by_port[22]["scheme"] is None
    assert by_port[80]["http"]["paths"][0] == {
        "path": "/admin",
        "method": "GET",
        "status": 200,
        "class": "exposed",
        "signature": "admin_page",
    }
    assert by_port[443]["scheme"] == "https" and by_port[443]["tls"]["grade"] == "F?"
    assert by_port[443]["tls"]["cert"]["days_left"] == 30
    assert "finding_fps" not in json.dumps(doc) and "truncated" not in target


def test_this_computer_binds_read_all_or_loopback():
    obs = ScanObs(
        {
            "127.0.0.1": TargetObs(
                "127.0.0.1",
                "This computer",
                {
                    5000: PortObs(5000, 5000, "open", bind="loopback", process="python"),
                    8080: PortObs(8080, 8080, "open", bind="exposed", process="node"),
                },
            )
        }
    )
    doc = network_document(make_plan({}), obs, EgressTotals(), {}, LocalTls(True, True))
    binds = {p["port"]: (p["bind"], p["process"]) for p in doc["targets"][0]["ports"]}
    assert binds == {5000: ("loopback", "python"), 8080: ("all", "node")}


def test_a_big_document_is_cut_per_target():
    banner = "B" * 1000
    paths = [HttpPath(f"/p{i}", "GET", 404, "absent", "<1k", "T" * 120) for i in range(10)]
    targets = {}
    for t in range(10):
        ip = f"10.0.0.{t + 1}"
        ports = {}
        for n in range(60):
            http = HttpObs("http", 200, "S" * 100, None, False, "T" * 120, False, None, None,
                           list(paths), None)  # fmt: skip
            ports[1000 + n] = PortObs(1000 + n, 1000 + n, "open", banner=banner, http=http)
        targets[ip] = TargetObs(ip, "big", ports)
    doc = network_document(
        make_plan({}), ScanObs(targets), EgressTotals(), {}, LocalTls(True, True)
    )
    size = len(json.dumps(doc).encode())
    assert size <= NETWORK_JSON_MAX
    assert len(doc["targets"]) == 10
    assert all(t["truncated"] is True for t in doc["targets"])
    assert all(t["counts"]["open"] == 60 for t in doc["targets"])
    assert all(0 < len(t["ports"]) < 60 for t in doc["targets"])
