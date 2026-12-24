import importlib.util
from pathlib import Path

import pytest

from tests.conftest import FIXTURE_PROJECTS
from tests.helpers import wait_for_scan, zip_project

needs_bandit = pytest.mark.skipif(
    importlib.util.find_spec("bandit") is None, reason="bandit not installed in the venv"
)


def _upload(client, archive: Path) -> str:
    with archive.open("rb") as fh:
        r = client.post("/api/uploads", files={"file": (archive.name, fh, "application/zip")})
    assert r.status_code == 201, r.text
    return r.json()["upload_id"]


@needs_bandit
def test_full_scan_of_flask_vibe_through_the_api(client, settings, tmp_path):
    upload_id = _upload(client, zip_project(tmp_path, FIXTURE_PROJECTS / "flask-vibe"))
    r = client.post(
        "/api/scans",
        json={"upload_id": upload_id, "mode": "full", "ai": {"triage": False, "review": False}},
    )
    assert r.status_code == 202, r.text
    scan_id = r.json()["scan_id"]

    body = wait_for_scan(client, scan_id)
    assert body["status"] == "done", body
    assert body["progress_pct"] == 100 and body["phase"] == "done" and body["error"] is None
    assert body["display_name"] == "flask-vibe.zip"
    summary = body["summary"]
    assert summary["total"] >= 8
    for cat in ("injection", "exposure", "protocols", "payload_svg"):
        assert summary["by_category"].get(cat, 0) >= 1, cat
    assert body["coverage"]["injection"] == "ran" and body["coverage"]["email_auth"] == "n/a"
    assert summary["grade"] in ("C", "D", "F")  # a dozen Bandit issues is never an A
    assert any(e["phase"] == "bandit" for e in body["events"])

    page = client.get(f"/api/scans/{scan_id}/findings?limit=200").json()
    assert page["total"] == summary["total"] == len(page["items"])
    assert page["items"][0]["severity"] in ("critical", "high")
    rule_ids = {f["rule_id"] for f in page["items"]}
    assert {"B608", "B602", "B301", "B506", "B501", "B324", "B113"} <= rule_ids
    # B201 (debug=True) and B104 (bind 0.0.0.0) sit on one line: one issue, the other rules merged
    # (the analyzer's same-line debug and bind findings too, M3 §8.2)
    bind = next(f for f in page["items"] if f["rule_id"] == "B104")
    merged = client.get(f"/api/findings/{bind['id']}").json()["evidence"]["merged"]
    assert [m["rule_id"] for m in merged] == [
        "B201",
        "vibescan.exposure.debug_mode",
        "vibescan.exposure.bind_all_interfaces",
    ]
    jwt = [f for f in page["items"] if f["category"] == "jwt"]
    assert jwt and jwt[0]["file"] == "config.py" and "secret123" in jwt[0]["snippet"]

    first = next(f for f in page["items"] if f["source_tool"] == "bandit")  # top is the analyzer's
    detail = client.get(f"/api/findings/{first['id']}").json()
    assert detail["context"] and detail["evidence"]["tool"] == "bandit"
    patched = client.patch(
        f"/api/findings/{first['id']}", json={"status": "confirmed", "note": "yes"}
    )
    assert patched.json()["status"] == "confirmed"
    assert client.get(f"/api/scans/{scan_id}/findings?status=confirmed").json()["total"] == 1

    diag = client.get(f"/api/scans/{scan_id}/diagnostics").json()
    assert {f["rel_path"] for f in diag["files"]} >= {
        "app.py",
        "auth.py",
        "config.py",
        "storage.py",
    }
    assert diag["scanner"]["bandit"]["returncode"] == 0

    workspace = next(settings.ws_dir.iterdir())
    assert (workspace / "src" / "app.py").is_file()
    assert not any(settings.uploads_dir.iterdir())  # archive deleted after extraction

    assert client.delete(f"/api/scans/{scan_id}").status_code == 204
    assert not workspace.exists()
    assert client.get(f"/api/scans/{scan_id}").status_code == 404
    assert client.get(f"/api/findings/{first['id']}").status_code == 404


@needs_bandit
def test_clean_control_has_zero_critical_or_high(client, tmp_path):
    upload_id = _upload(client, zip_project(tmp_path, FIXTURE_PROJECTS / "clean-control"))
    scan_id = client.post("/api/scans", json={"upload_id": upload_id, "mode": "full"}).json()[
        "scan_id"
    ]
    body = wait_for_scan(client, scan_id)
    assert body["status"] == "done", body
    by_sev = body["summary"]["by_severity"]
    assert by_sev["critical"] == 0 and by_sev["high"] == 0, body["summary"]["top"]
    assert body["summary"]["grade"] in ("A", "B")


@needs_bandit
def test_targeted_scan_only_reports_selected_categories(client, tmp_path):
    upload_id = _upload(client, zip_project(tmp_path, FIXTURE_PROJECTS / "flask-vibe"))
    r = client.post(
        "/api/scans",
        json={"upload_id": upload_id, "mode": "targeted", "categories": ["injection", "protocols"]},
    )
    assert r.status_code == 202
    body = wait_for_scan(client, r.json()["scan_id"])
    assert body["status"] == "done" and body["categories"] == ["injection", "protocols"]
    assert set(body["summary"]["by_category"]) <= {"injection", "protocols"}
    assert body["coverage"]["exposure"] == "n/a" and body["coverage"]["injection"] == "ran"


def test_cancel_a_queued_scan_through_the_api(client, tmp_path):
    upload_id = _upload(client, zip_project(tmp_path, FIXTURE_PROJECTS / "flask-vibe"))
    scan_id = client.post("/api/scans", json={"upload_id": upload_id, "mode": "full"}).json()[
        "scan_id"
    ]
    r = client.post(f"/api/scans/{scan_id}/cancel")
    assert r.status_code == 202
    body = wait_for_scan(client, scan_id, timeout_s=60)
    assert body["status"] == "cancelled"
    assert body["events"][-1]["message"] == "Cancelled by user"
    assert client.post(f"/api/scans/{scan_id}/cancel").status_code == 409
