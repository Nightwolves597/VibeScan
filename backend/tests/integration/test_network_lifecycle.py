"""Network scans through the real app and worker: cancel, the kill switch, the one worker
shared with code scans, and duplicate targets.

`quiet_box` serves silent fakes on the 21/22/25 slots (speaks-first ports that never greet), so
a check of 127.0.0.1 sits in `net_services` for the banner timeout. Request it before `client`.
"""

import importlib.util
import time
from collections.abc import Iterator

import pytest

from app.config import get_settings
from app.network.job import KILLED_TEXT
from tests.conftest import FIXTURE_PROJECTS
from tests.fakes import netbox as fk
from tests.helpers import wait_for_scan, zip_project
from tests.network_helpers import no_blocked_network

no_blocked_network = no_blocked_network  # autouse here: a guard refusal fails the test (I5)

H = {"X-VibeScan": "1"}
BODY = {
    "kind": "network",
    "target": {"mode": "host", "host": "127.0.0.1"},
    "attestation": {
        "owned": True,
        "text_version": "net-v1",
        "retyped": "127.0.0.1",
        "confirmed_public": False,
    },
}
needs_bandit = pytest.mark.skipif(
    importlib.util.find_spec("bandit") is None, reason="bandit not installed in the venv"
)


@pytest.fixture
def quiet_box(tmp_data_dir, monkeypatch: pytest.MonkeyPatch) -> Iterator[fk.NetBox]:
    with fk.NetBox() as box:
        for port in (21, 22, 25):
            box.add(fk.silent(), plan_port=port)
        monkeypatch.setenv("VIBESCAN_NETWORK_TEST_SLOTS", box.slots_env())
        get_settings.cache_clear()
        yield box
    get_settings.cache_clear()


def start(client) -> str:
    r = client.post("/api/scans", json=BODY, headers=H)
    assert r.status_code == 202, r.text
    return r.json()["scan_id"]


def wait_for_phase(client, scan_id: str, phase: str, timeout_s: float = 10.0) -> dict:
    deadline = time.monotonic() + timeout_s
    while time.monotonic() < deadline:
        body = client.get(f"/api/scans/{scan_id}").json()
        if body["phase"] == phase:
            return body
        assert body["status"] in ("queued", "running"), body
        time.sleep(0.02)
    raise AssertionError(f"scan {scan_id} never reached {phase}")


def findings(client, scan_id: str) -> list[dict]:
    return client.get(f"/api/scans/{scan_id}/findings?limit=500").json()["items"]


def test_cancel_through_the_api_within_two_seconds(quiet_box, client):
    sid = start(client)
    wait_for_phase(client, sid, "net_services")
    t0 = time.monotonic()
    assert client.post(f"/api/scans/{sid}/cancel", json={}, headers=H).status_code == 202
    scan = wait_for_scan(client, sid, timeout_s=2.0)
    assert time.monotonic() - t0 < 2.0
    assert scan["status"] == "cancelled" and findings(client, sid) == []
    time.sleep(0.1)
    assert sum(svc.open_now for svc in quiet_box.services()) == 0


def test_kill_switch_cancels_a_running_check(quiet_box, client):
    sid = start(client)
    wait_for_phase(client, sid, "net_services")
    r = client.patch("/api/settings", json={"network_enabled": False}, headers=H)
    assert r.status_code == 200, r.text
    scan = wait_for_scan(client, sid, timeout_s=2.0)
    assert scan["status"] == "cancelled"
    plain = [e for e in scan["events"] if e["type"] is None]
    assert plain[-1]["message"] == KILLED_TEXT == "Network checks were turned off"
    assert findings(client, sid) == []


@needs_bandit
def test_a_code_scan_waits_behind_a_network_scan(quiet_box, client, tmp_path):
    archive = zip_project(tmp_path, FIXTURE_PROJECTS / "flask-vibe")
    with archive.open("rb") as fh:
        r = client.post("/api/uploads", files={"file": (archive.name, fh, "application/zip")})
    assert r.status_code == 201, r.text
    upload_id = r.json()["upload_id"]
    net = start(client)
    wait_for_phase(client, net, "net_services")
    r = client.post(
        "/api/scans",
        json={"upload_id": upload_id, "mode": "full", "ai": {"triage": False, "review": False}},
        headers=H,
    )
    assert r.status_code == 202, r.text
    code = r.json()["scan_id"]
    queued = client.get(f"/api/scans/{code}").json()
    assert queued["status"] == "queued"
    assert queued["waiting_for"] == {
        "kind": "network_scan",
        "scan_id": net,
        "display_name": "127.0.0.1",
    }
    assert wait_for_scan(client, net, timeout_s=60)["status"] == "done"
    assert wait_for_scan(client, code)["status"] == "done"


def test_duplicate_target_conflicts(quiet_box, client):
    first = start(client)
    r = client.post("/api/scans", json=BODY, headers=H)
    assert r.status_code == 409, r.text
    error = r.json()["error"]
    assert error["code"] == "conflict"
    assert error["message"] == "A check of 127.0.0.1 is already queued or running"
    client.post(f"/api/scans/{first}/cancel", json={}, headers=H)
    assert wait_for_scan(client, first, timeout_s=5)["status"] == "cancelled"
