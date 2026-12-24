import pytest

from tests.seed import seed_finding, seed_project, seed_scan

SEVERITY_STATUS = [
    ("critical", "open"),
    ("high", "confirmed"),
    ("medium", "open"),
    ("low", "fixed"),
    ("info", "dismissed"),
    ("high", "false_positive"),
]


@pytest.fixture
def scan_id(session_factory):
    sid = seed_scan(session_factory, seed_project(session_factory, "p"))
    for n, (sev, status) in enumerate(SEVERITY_STATUS):
        seed_finding(session_factory, sid, fingerprint=f"f{n}", severity=sev, status=status)
    return sid


def _pairs(client, scan_id, query: str) -> list[tuple[str, str]]:
    r = client.get(f"/api/scans/{scan_id}/findings?{query}")
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["total"] == len(body["items"])
    return [(f["severity"], f["status"]) for f in body["items"]]


def test_fix_soon_view(client, scan_id):
    got = _pairs(client, scan_id, "severity=critical,high,medium&status=open,confirmed")
    assert got == [("critical", "open"), ("high", "confirmed"), ("medium", "open")]


def test_done_view(client, scan_id):
    got = _pairs(client, scan_id, "status=fixed,false_positive,accepted_risk,dismissed")
    assert sorted(got) == [("high", "false_positive"), ("info", "dismissed"), ("low", "fixed")]


def test_single_values_still_work(client, scan_id):
    assert _pairs(client, scan_id, "severity=low") == [("low", "fixed")]
    assert len(_pairs(client, scan_id, "status=open")) == 2


def test_spaces_empty_items_and_duplicates_are_tolerated(client, scan_id):
    got = _pairs(client, scan_id, "severity=%20high%20,,high,&status=")
    assert sorted(got) == [("high", "confirmed"), ("high", "false_positive")]
    assert len(_pairs(client, scan_id, "severity=")) == 6


@pytest.mark.parametrize(
    "query", ["severity=critical,urgent", "status=open,closed", "severity=High", "status=Fixed"]
)
def test_unknown_values_are_422_with_the_envelope(client, scan_id, query):
    r = client.get(f"/api/scans/{scan_id}/findings?{query}")
    assert r.status_code == 422
    err = r.json()["error"]
    assert err["code"] == "validation_error" and err["message"].startswith("Unknown ")
    assert "Use any of:" in err["hint"]
