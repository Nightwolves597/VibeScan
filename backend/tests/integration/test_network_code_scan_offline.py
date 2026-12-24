"""A code scan never opens an egress session (R72): with the network module registered, a Full
scan of flask-vibe through the API keeps `netpolicy.live_sessions()` empty from start to finish
and never trips the no-real-network guard."""

import importlib.util
import threading

import pytest

from app import netpolicy
from app.jobs import kinds
from tests import netguard
from tests.conftest import FIXTURE_PROJECTS
from tests.helpers import wait_for_scan, zip_project
from tests.network_helpers import no_blocked_network

no_blocked_network = no_blocked_network  # autouse here: a guard refusal fails the test (I5)

POLL_S = 0.05


@pytest.fixture
def blocked(monkeypatch: pytest.MonkeyPatch) -> list[str]:
    """Every attempt the shared guard refuses, recorded even when a worker swallows the raise."""
    seen: list[str] = []
    real = netguard._blocked

    def record(name, host):
        seen.append(f"{name} to {host!r}")
        return real(name, host)

    monkeypatch.setattr(netguard, "_blocked", record)
    return seen


class SessionPoller:
    """Records `netpolicy.live_sessions()` every 50 ms on a background thread."""

    def __init__(self) -> None:
        self.samples: list[list] = []
        self._stop = threading.Event()
        self._thread = threading.Thread(target=self._run, name="session-poller", daemon=True)

    def _run(self) -> None:
        while not self._stop.is_set():
            self.samples.append(list(netpolicy.live_sessions()))
            self._stop.wait(POLL_S)

    def __enter__(self) -> "SessionPoller":
        self._thread.start()
        return self

    def __exit__(self, *exc: object) -> None:
        self._stop.set()
        self._thread.join(5)


@pytest.mark.skipif(importlib.util.find_spec("bandit") is None, reason="bandit not installed")
def test_a_full_code_scan_opens_no_egress_session(client, tmp_path, blocked):
    assert kinds.scan_kind("network") is not None  # the lifespan registered the network kind
    archive = zip_project(tmp_path, FIXTURE_PROJECTS / "flask-vibe")
    with SessionPoller() as poller:
        with archive.open("rb") as fh:
            r = client.post("/api/uploads", files={"file": (archive.name, fh, "application/zip")})
        assert r.status_code == 201, r.text
        r = client.post(
            "/api/scans",
            json={
                "upload_id": r.json()["upload_id"],
                "mode": "full",
                "ai": {"triage": False, "review": False},
            },
        )
        assert r.status_code == 202, r.text
        scan = wait_for_scan(client, r.json()["scan_id"])
    assert scan["status"] == "done", scan
    assert len(poller.samples) >= 2
    assert all(sample == [] for sample in poller.samples)
    assert blocked == []
