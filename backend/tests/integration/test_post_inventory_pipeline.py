"""Post-inventory steps inside a real code scan (contract R74)."""

from pathlib import Path

from app.jobs import hooks
from tests.helpers import make_zip, wait_for_scan


def scan_zip(client, tmp_path: Path, files: dict[str, bytes]) -> dict:
    archive = make_zip(tmp_path, files)
    up = client.post(
        "/api/uploads", files={"file": ("p.zip", archive.read_bytes(), "application/zip")}
    )
    assert up.status_code == 201, up.text
    created = client.post("/api/scans", json={"upload_id": up.json()["upload_id"], "mode": "full"})
    assert created.status_code == 202, created.text
    return wait_for_scan(client, created.json()["scan_id"])


def test_post_inventory_keys_land_in_the_summary(client, tmp_path):
    seen = {}

    def step(c):
        seen["files"] = sorted(f.rel_path for f in c.files)
        seen["src"] = c.src.is_dir()
        return {"test_keys": [{"domain": "shop.dev"}]}

    hooks.register_post_inventory("test_email_domains", step, keys=("test_keys",))
    scan = scan_zip(
        client, tmp_path, {"app.py": b"print(1)\n", ".env.example": b"MAIL_FROM=a@shop.dev\n"}
    )
    assert scan["status"] == "done"
    assert scan["summary"]["test_keys"] == [{"domain": "shop.dev"}]
    assert seen == {"files": [".env.example", "app.py"], "src": True}
    diag = client.get(f"/api/scans/{scan['id']}/diagnostics").json()
    assert diag["extra"]["inventory_steps"]["test_email_domains"]["status"] == "ok"


def test_a_failing_step_never_fails_the_scan(client, tmp_path):
    def boom(c):
        raise RuntimeError("boom")

    hooks.register_post_inventory("test_email_domains", boom, keys=("test_keys",))
    scan = scan_zip(client, tmp_path, {"app.py": b"print(1)\n"})
    assert scan["status"] == "done" and "test_keys" not in scan["summary"]
    events = client.get(f"/api/scans/{scan['id']}/diagnostics").json()["events"]
    assert any(
        e["level"] == "warn" and e["message"] == "test_email_domains failed: RuntimeError: boom"
        for e in events
    )
