# ruff: noqa: F811  (the fake_dns fixture imported from tests.fakes.dns_server is a parameter)
"""`/api/email/status`, `/api/email/preview` and `/api/email/checks` (M6-B12).

None of the three opens a socket: the status reads this PC's resolver configuration only
(here the FakeDns address through `VIBESCAN_DNS_RESOLVER_FOR_TESTS`, which must see no query),
under the shared no-real-network guard (R100) the autouse `no_real_network` fixture installs.
"""

from datetime import UTC, datetime
from pathlib import Path

import pytest

from app.api import email as email_api
from app.db.models import Scan
from app.email.live import NoResolver, Resolver
from tests.fakes.dns_server import fake_dns  # noqa: F401
from tests.helpers import wait_for_scan
from tests.seed import seed_scan

PASTE = Path(__file__).parents[1] / "fixtures" / "email" / "paste"
ATT = {"owned": True, "text_version": "email-v1"}


@pytest.fixture(autouse=True)
def fresh_resolver_cache():
    email_api.reset_resolver_cache()
    yield
    email_api.reset_resolver_cache()


def test_status_with_the_opt_in_off_reads_nothing(client, monkeypatch):
    monkeypatch.setattr(
        email_api, "discover_resolvers", lambda s: pytest.fail("must not read resolvers")
    )
    assert client.get("/api/email/status").json() == {
        "live_allowed": False,
        "resolvers": [],
        "resolver_error": None,
        "limits": {"max_domains": 5, "max_queries": 120, "wall_s": 60.0, "max_paste_chars": 65536},
    }


def test_status_with_the_opt_in_on_names_the_resolver(fake_dns, client):
    email_api.reset_resolver_cache()
    client.patch("/api/settings", json={"allow_dns_live": True})
    body = client.get("/api/email/status").json()
    assert body["live_allowed"] is True and body["resolvers"] == [fake_dns.address]
    assert body["resolver_error"] is None and fake_dns.seen == []


def test_status_reports_a_missing_resolver(client, monkeypatch):
    email_api.reset_resolver_cache()
    monkeypatch.setattr(
        email_api, "discover_resolvers", lambda s: (_ for _ in ()).throw(NoResolver())
    )
    client.patch("/api/settings", json={"allow_dns_live": True})
    body = client.get("/api/email/status").json()
    assert body["resolver_error"] == "VibeScan could not find this PC's DNS resolver"
    assert body["resolvers"] == []


def test_status_caches_the_resolvers_for_30_seconds(client, monkeypatch):
    calls: list[object] = []

    def discover(settings):
        calls.append(settings)
        return [Resolver("192.0.2.53")]

    monkeypatch.setattr(email_api, "discover_resolvers", discover)
    client.patch("/api/settings", json={"allow_dns_live": True})
    assert client.get("/api/email/status").json()["resolvers"] == ["192.0.2.53"]
    assert client.get("/api/email/status").json()["resolvers"] == ["192.0.2.53"]
    assert len(calls) == 1 and email_api.RESOLVER_CACHE_S == 30.0
    email_api.reset_resolver_cache()
    client.get("/api/email/status")
    assert len(calls) == 2


def test_preview_shapes(client):
    text = (PASTE / "dig_answer.txt").read_text("utf-8") + (
        "\nDKIM-Signature: v=1; a=rsa-sha256; d=shop.dev; s=s1; b=x\n"
    )
    body = client.post("/api/email/preview", json={"domains": ["shop.dev"], "pasted": text}).json()
    [d] = body["domains"]
    assert d["domain"] == "shop.dev"
    assert [(r["type"], r["state"], r["source"]) for r in d["records"]] == [
        ("spf", "found", "dig"),
        ("dmarc", "found", "dig"),
        ("spf", "found", "dig"),
        ("mx", "found", "dig"),
    ]
    assert d["records"][0]["raw_preview"] == "v=spf1 include:_spf.google.com ~all"
    assert [r["name"] for r in d["records"]] == [
        "shop.dev",
        "_dmarc.shop.dev",
        "_spf.google.com",
        "shop.dev",
    ]
    assert d["not_provided"] == ["dkim", "mta_sts", "tls_rpt", "bimi"]
    assert d["selectors_from_headers"] == ["s1"]
    assert (body["unattributed"], body["warnings"]) == (0, [])


def test_preview_splits_records_per_domain_and_cleans_the_preview(client):
    pasted = (
        'shop.dev. IN TXT "v=spf1 include:_spf.mail.dev -all"\n'
        '_spf.mail.dev. IN TXT "v=spf1 ip4:192.0.2.0/24 -all"\n'
        'b.dev. IN TXT "v=spf1 \x07' + "a" * 300 + ' -all"\n'
    )
    body = client.post(
        "/api/email/preview", json={"domains": ["shop.dev", "B.dev"], "pasted": pasted}
    ).json()
    shop, b = body["domains"]
    assert (shop["domain"], b["domain"]) == ("shop.dev", "b.dev")
    assert [r["name"] for r in shop["records"]] == ["shop.dev", "_spf.mail.dev"]
    assert [r["name"] for r in b["records"]] == ["b.dev"]
    preview = b["records"][0]["raw_preview"]
    assert len(preview) == 160 and "\x07" not in preview and "�" in preview
    assert shop["selectors_from_headers"] == [] and b["not_provided"][0] == "dmarc"


def test_preview_errors(client):
    too_long = {"domains": ["shop.dev"], "pasted": "x" * 65_537}
    assert client.post("/api/email/preview", json=too_long).json()["error"]["code"] == (
        "paste_too_large"
    )
    both_bad = {"domains": ["a b"], "pasted": "x" * 65_537}  # the size is checked first
    assert client.post("/api/email/preview", json=both_bad).json()["error"]["code"] == (
        "paste_too_large"
    )
    bad_domain = {"domains": ["a b"], "pasted": "v=spf1 -all"}
    assert client.post("/api/email/preview", json=bad_domain).json()["error"]["code"] == (
        "domain_not_allowed"
    )
    assert client.post("/api/email/preview", json={"domains": [], "pasted": "x"}).status_code == 422
    r = client.post(
        "/api/email/preview",
        json={"domains": ["shop.dev"], "pasted": "v=spf1 -all"},
        headers={"X-VibeScan": ""},
    )
    assert r.status_code == 403  # the existing POST header rule still applies


def test_preview_writes_nothing(client):
    before = client.get("/api/scans").json()["items"]
    body = {"domains": ["shop.dev"], "pasted": "v=spf1 -all"}
    assert client.post("/api/email/preview", json=body).status_code == 200
    assert client.get("/api/scans").json()["items"] == before


def test_checks_return_the_latest_email_scan_per_domain(client, session_factory):
    old = seed_scan(
        session_factory,
        None,
        kind="email",
        target={"label": "Email · shop.dev", "domains": ["shop.dev"]},
        created_at=datetime(2026, 11, 1, tzinfo=UTC),
    )
    seed_scan(session_factory, None)  # a code scan never matches
    body = {
        "kind": "email",
        "attestation": ATT,
        "target": {
            "domains": ["b.dev", "shop.dev"],
            "mode": "pasted",
            "pasted": 'shop.dev. IN TXT "v=spf1 +all"\nb.dev. IN TXT "v=spf1 -all"',
        },
    }
    # The real job runs, so the grade is the one it computed.
    new = wait_for_scan(client, client.post("/api/scans", json=body).json()["scan_id"])["id"]
    params = [("domain", "shop.dev"), ("domain", "none.dev"), ("domain", "B.dev")]
    items = client.get("/api/email/checks", params=params).json()["items"]
    assert [(i["domain"], i["scan_id"]) for i in items] == [("shop.dev", new), ("b.dev", new)]
    assert old != new
    # R102: one critical -> risk 10 -> B, partial coverage does not withhold the grade.
    assert (items[0]["grade"], items[0]["coverage"]) == ("B", "partial")
    assert items[0]["counts"] == {"critical": 1, "high": 0, "medium": 0, "low": 0, "info": 0}
    assert (items[0]["status"], items[0]["mode"]) == ("done", "pasted")
    assert items[0]["finished_at"] is not None
    assert client.get("/api/email/checks").status_code == 422
    eleven = [("domain", f"d{i}.dev") for i in range(11)]
    response = client.get("/api/email/checks", params=eleven)
    assert response.status_code == 422
    assert response.json()["error"]["code"] == "validation_error"
    assert response.json()["error"]["hint"] == "query.domain: give 1 to 10 domains"


def test_checks_include_unfinished_scans_and_skip_invalid_domains(client, session_factory):
    running = seed_scan(
        session_factory,
        None,
        status="running",
        kind="email",
        target={"label": "Email · shop.dev", "domains": ["shop.dev"], "mode": "live"},
    )
    params = [("domain", "a b"), ("domain", "shop.dev"), ("domain", "SHOP.dev")]
    items = client.get("/api/email/checks", params=params).json()["items"]
    assert items == [
        {
            "domain": "shop.dev",
            "scan_id": running,
            "status": "running",
            "mode": "live",
            "finished_at": None,
            "grade": None,
            "coverage": None,
            "counts": {},
        }
    ]
    only_bad = client.get("/api/email/checks", params=[("domain", "a b")])
    assert only_bad.status_code == 200 and only_bad.json() == {"items": []}


def test_checks_match_only_scans_that_name_the_domain(client, session_factory):
    mine = seed_scan(
        session_factory,
        None,
        kind="email",
        target={"label": "Email · shop.dev", "domains": ["mail.shop.dev", "shop.dev"]},
    )
    later = datetime(2026, 12, 1, tzinfo=UTC)
    seed_scan(
        session_factory, None, kind="email", target={"domains": ["other.dev"]}, created_at=later
    )
    seed_scan(session_factory, None, kind="email", target={"domains": "shop.dev"}, created_at=later)
    broken = seed_scan(session_factory, None, kind="email", created_at=later)
    with session_factory() as s:
        s.get(Scan, broken).target_json = "not json"
        s.commit()
    items = client.get("/api/email/checks", params=[("domain", "shop.dev")]).json()["items"]
    assert [(i["scan_id"], i["grade"], i["mode"]) for i in items] == [(mine, "B", "pasted")]
    assert items[0]["counts"] == {}  # the seeded summary has no by_severity
