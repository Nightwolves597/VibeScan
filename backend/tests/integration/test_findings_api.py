from datetime import UTC, datetime, timedelta

import pytest

from app.db.models import Finding, Scan
from app.ids import new_id


def _seed(sf) -> int:
    sid = new_id()
    with sf() as s:
        s.add(
            Scan(
                id=sid,
                upload_id=None,
                mode="full",
                categories_json="[]",
                status="done",
                phase="done",
                progress_pct=100,
            )
        )
        s.flush()
        f = Finding(
            scan_id=sid,
            fingerprint="f" * 40,
            category="injection",
            title="SQL",
            severity="high",
            severity_static="high",
            confidence="high",
            cwe="CWE-89",
            owasp="A03:2021",
            file="db.py",
            line_start=3,
            line_end=3,
            snippet="cur.execute(q)",
            context_json='["a", "b"]',
            evidence_json='{"tool": "bandit", "test_id": "B608"}',
            remediation="Use params",
            source_tool="bandit",
            rule_id="B608",
            status="open",
            note=None,
        )
        s.add(f)
        s.commit()
        return f.id


def test_get_finding_detail(client, session_factory):
    fid = _seed(session_factory)
    r = client.get(f"/api/findings/{fid}")
    assert r.status_code == 200
    body = r.json()
    assert body["id"] == fid and body["title"] == "SQL" and body["status"] == "open"
    assert body["context"] == ["a", "b"] and body["evidence"]["test_id"] == "B608"
    assert body["severity_ai"] is None and body["grounded"] is None and body["note"] is None
    r = client.get("/api/findings/999999")
    assert r.status_code == 404 and r.json()["error"]["code"] == "not_found"
    assert client.get("/api/findings/not-an-int").status_code == 422


@pytest.mark.parametrize(
    "status", ["confirmed", "fixed", "false_positive", "accepted_risk", "dismissed", "open"]
)
def test_patch_status_and_note(client, session_factory, status):
    fid = _seed(session_factory)
    r = client.patch(f"/api/findings/{fid}", json={"status": status, "note": f"because {status}"})
    assert r.status_code == 200
    assert r.json()["status"] == status and r.json()["note"] == f"because {status}"
    with session_factory() as s:
        row = s.get(Finding, fid)
        assert row.status == status and row.note == f"because {status}"


def test_patch_note_semantics(client, session_factory):
    fid = _seed(session_factory)
    client.patch(f"/api/findings/{fid}", json={"status": "confirmed", "note": "keep me"})
    r = client.patch(f"/api/findings/{fid}", json={"status": "accepted_risk"})  # note omitted
    assert r.json()["note"] == "keep me" and r.json()["status"] == "accepted_risk"
    r = client.patch(f"/api/findings/{fid}", json={"status": "accepted_risk", "note": None})
    assert r.json()["note"] is None


def test_patch_validation_and_guards(client, session_factory):
    fid = _seed(session_factory)
    r = client.patch(f"/api/findings/{fid}", json={"status": "nonsense"})
    assert r.status_code == 422 and r.json()["error"]["code"] == "validation_error"
    r = client.patch(f"/api/findings/{fid}", json={"status": "open", "note": "x" * 4001})
    assert r.status_code == 422
    r = client.patch(f"/api/findings/{fid}", json={"note": "no status"})
    assert r.status_code == 422
    assert client.patch("/api/findings/999999", json={"status": "open"}).status_code == 404
    r = client.patch(f"/api/findings/{fid}", json={"status": "open"}, headers={"X-VibeScan": "0"})
    assert r.status_code == 403
    r = client.patch(
        f"/api/findings/{fid}",
        content=b"status=open",
        headers={"Content-Type": "application/x-www-form-urlencoded"},
    )
    assert r.status_code == 415


@pytest.mark.parametrize("value", ["99999999999999999999999", "0", "-1", "9223372036854775808"])
def test_finding_id_out_of_range_is_a_422_envelope(client, value):
    for method in ("get", "patch"):
        kwargs = {"json": {"status": "open"}} if method == "patch" else {}
        r = getattr(client, method)(f"/api/findings/{value}", **kwargs)
        assert r.status_code == 422, (method, value, r.text)
        assert r.json()["error"]["code"] == "validation_error"


def test_finding_id_at_the_int64_maximum_is_a_plain_404(client):
    assert client.get(f"/api/findings/{2**63 - 1}").status_code == 404


def test_detail_has_triage_timestamps_null_until_triaged(client, session_factory):
    body = client.get(f"/api/findings/{_seed(session_factory)}").json()
    assert body["status_changed_at"] is None and body["resolved_at"] is None


def test_status_change_sets_status_changed_at_in_utc_z(client, session_factory):
    fid = _seed(session_factory)
    before = datetime.now(UTC) - timedelta(seconds=1)
    body = client.patch(f"/api/findings/{fid}", json={"status": "fixed"}).json()
    stamp = body["status_changed_at"]
    assert body["status"] == "fixed" and stamp.endswith("Z")
    assert before <= datetime.fromisoformat(stamp) <= datetime.now(UTC) + timedelta(seconds=1)


def test_note_only_patch_keeps_status_changed_at(client, session_factory):
    fid = _seed(session_factory)
    first = client.patch(f"/api/findings/{fid}", json={"status": "fixed"}).json()
    again = client.patch(f"/api/findings/{fid}", json={"status": "fixed", "note": "done"}).json()
    assert again["note"] == "done"
    assert again["status_changed_at"] == first["status_changed_at"]
    back = client.patch(f"/api/findings/{fid}", json={"status": "open"}).json()
    assert back["status_changed_at"] >= first["status_changed_at"]


def test_unknown_status_is_422_and_changes_nothing(client, session_factory):
    fid = _seed(session_factory)
    r = client.patch(f"/api/findings/{fid}", json={"status": "closed"})
    assert r.status_code == 422 and r.json()["error"]["code"] == "validation_error"
    assert client.get(f"/api/findings/{fid}").json()["status"] == "open"
