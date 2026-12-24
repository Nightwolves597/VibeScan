"""Sending-domain harvesting inside a real code scan (spec §7, contract R74).

Real app, runner and pipeline; the email plugin is loaded by app start-up. Nothing is looked up.
"""

import json
from pathlib import Path

from app.email import harvest as harvest_mod
from tests.helpers import wait_for_scan, zip_project

MAIL_VIBE = Path(__file__).parents[1] / "fixtures" / "projects" / "mail-vibe"


def scan_of(client, tmp_path):
    archive = zip_project(tmp_path, MAIL_VIBE)
    with archive.open("rb") as fh:
        up = client.post("/api/uploads", files={"file": ("mail-vibe.zip", fh, "application/zip")})
    assert up.status_code == 201, up.text
    created = client.post("/api/scans", json={"upload_id": up.json()["upload_id"], "mode": "full"})
    assert created.status_code == 202, created.text
    return wait_for_scan(client, created.json()["scan_id"])


def test_a_code_scan_lists_its_sending_domains_and_looks_nothing_up(client, tmp_path):
    scan = scan_of(client, tmp_path)
    assert scan["status"] == "done" and scan["kind"] == "code"
    expected = json.loads((MAIL_VIBE / "EXPECTED.json").read_text("utf-8"))
    assert scan["summary"]["email_domains"] == expected
    assert scan["coverage"]["email_auth"] == "n/a"
    assert any(
        e["message"] == "Found 2 possible sending domains (nothing was looked up)"
        for e in scan["events"]
    )
    assert not [e for e in scan["events"] if e["type"] == "egress"]
    diag = client.get(f"/api/scans/{scan['id']}/diagnostics").json()
    assert diag["extra"]["inventory_steps"]["email_domains"]["status"] == "ok"


def test_a_failing_harvest_does_not_fail_the_scan(client, tmp_path, monkeypatch):
    monkeypatch.setattr(harvest_mod, "harvest", lambda *a, **k: 1 / 0)
    scan = scan_of(client, tmp_path)
    assert scan["status"] == "done" and "email_domains" not in scan["summary"]
    assert any(
        e["level"] == "warn" and e["message"].startswith("email_domains failed: ZeroDivisionError")
        for e in scan["events"]
    )
