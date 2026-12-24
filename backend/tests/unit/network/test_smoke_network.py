"""The `--network` block of scripts/smoke_test.py (R91): its registration and its checks."""

import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

from tests.script_helpers import load_script

smoke = load_script("smoke_test")
OWN = 8123


def finding(rule, severity="info", port=OWN, **evidence):
    return {
        "rule_id": f"vibescan.net.{rule}",
        "severity": severity,
        "title": f"{rule} on {port}",
        "evidence": {"port": port, **evidence},
    }


def loopback_row(*entries):
    return finding("listeners_loopback", port=0, observed=list(entries))


def result(status="done", findings=None):
    rows = [loopback_row(f"{OWN} python (VibeScan)", "11434 ollama (Ollama)")]
    return {"id": "s1", "status": status, "error": None, "findings": rows + (findings or [])}


def test_run_network_smoke_is_registered_under_network():
    entry = smoke.EXTRA_SMOKES["network"]
    assert entry.run is smoke.run_network_smoke
    assert entry.check is smoke.check_network_result
    assert (entry.sink, entry.env) == (None, None)


def test_a_clean_result_has_no_problems():
    assert smoke.check_network_result(result(), OWN) == []
    other = finding("datastore_no_auth", "high", port=6379)
    assert smoke.check_network_result(result(findings=[other]), OWN) == []


def test_a_high_finding_on_the_own_port_is_one_problem_naming_it():
    bad = finding("http_login_plaintext", "high")
    problems = smoke.check_network_result(result(findings=[bad]), OWN)
    assert len(problems) == 1
    assert "http_login_plaintext" in problems[0] and str(OWN) in problems[0]


def test_a_failed_scan_is_one_problem():
    problems = smoke.check_network_result({**result("failed"), "error": "boom"}, OWN)
    assert len(problems) == 1 and "failed" in problems[0]


def test_the_own_port_must_be_listed_as_loopback_only():
    missing = {**result(), "findings": [loopback_row("11434 ollama (Ollama)")]}
    (problem,) = smoke.check_network_result(missing, OWN)
    assert "listeners_loopback" in problem and str(OWN) in problem
    longer = {**result(), "findings": [loopback_row(f"{OWN}1 node")]}
    assert len(smoke.check_network_result(longer, OWN)) == 1


class FakeBackend(BaseHTTPRequestHandler):
    """The four routes run_network_smoke uses; a this-computer check that finishes at once."""

    posted: list[dict] = []

    def log_message(self, *args):
        pass

    def _send(self, status, body):
        raw = json.dumps(body).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    def do_GET(self):
        if self.path == "/api/attestations/network":
            self._send(200, {"kind": "network", "text_version": "net-v9"})
        elif self.path == "/api/scans/n1":
            self._send(200, {"id": "n1", "status": "done", "phase": "done", "progress_pct": 100})
        elif self.path.startswith("/api/scans/n1/findings"):
            self._send(200, {"total": 1, "items": [loopback_row(f"{OWN} python")]})
        else:
            self._send(404, {"error": {"code": "not_found"}})

    def do_POST(self):
        length = int(self.headers["Content-Length"])
        type(self).posted.append(json.loads(self.rfile.read(length)))
        self._send(202, {"scan_id": "n1"})


@pytest.fixture
def backend():
    FakeBackend.posted = []
    server = ThreadingHTTPServer(("127.0.0.1", 0), FakeBackend)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    yield f"http://127.0.0.1:{server.server_address[1]}"
    server.shutdown()
    server.server_close()


def test_run_network_smoke_attests_this_computer_and_returns_the_findings(backend, monkeypatch):
    monkeypatch.setattr(smoke, "POLL_S", 0.01)
    got = smoke.run_network_smoke(backend, 5.0)
    assert FakeBackend.posted == [
        {
            "kind": "network",
            "target": {"mode": "this_machine"},
            "attestation": {
                "owned": True,
                "text_version": "net-v9",
                "retyped": None,
                "confirmed_public": False,
            },
        }
    ]
    assert got["status"] == "done" and len(got["findings"]) == 1
    assert smoke.check_network_result(got, OWN) == []
