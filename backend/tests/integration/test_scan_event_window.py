import json

from app.db.models import Scan, ScanEvent
from app.jobs.events import EgressRow, ScanEvents
from tests.seed import seed_scan


def _events(session_factory, scan_id, plain: int, finding: int, ai: int = 0) -> None:
    with session_factory() as s:
        for n in range(plain):
            s.add(ScanEvent(scan_id=scan_id, phase="bandit", level="info", message=f"log {n}"))
            if n < finding:
                s.add(
                    ScanEvent(
                        scan_id=scan_id,
                        phase="scan",
                        level="info",
                        message=f"Finding {n}",
                        type="finding",
                        finding_id=n + 1,
                        severity="high",
                        file="app.py",
                        line=n + 1,
                    )
                )
        for n in range(ai):  # after the scan: the AI job's log-only events
            s.add(ScanEvent(scan_id=scan_id, phase="ai_triage", level="info", message=f"ai {n}"))
        s.commit()


def test_detail_window_keeps_50_log_events_beside_20_finding_events(
    client, session_factory
):  # RF 3
    scan_id = seed_scan(session_factory, None, status="running")
    _events(session_factory, scan_id, plain=60, finding=30)
    events = client.get(f"/api/scans/{scan_id}").json()["events"]
    plain = [e for e in events if e["type"] is None]
    found = [e for e in events if e["type"] == "finding"]
    assert (len(plain), len(found)) == (50, 20)
    assert plain[0]["message"] == "log 10" and found[0]["title"] == "Finding 10"
    assert found[-1] == {
        **found[-1],
        "finding_id": 30,
        "severity": "high",
        "file": "app.py",
        "line": 30,
    }
    assert [e["title"] or e["message"] for e in events][:3] == [
        "log 10",
        "Finding 10",
        "log 11",
    ]  # by id


def test_ai_events_have_their_own_bucket_and_never_push_out_the_phase_log(
    client, session_factory
):  # R39
    scan_id = seed_scan(session_factory, None)
    _events(session_factory, scan_id, plain=60, finding=30, ai=45)
    events = client.get(f"/api/scans/{scan_id}").json()["events"]
    ai = [e for e in events if e["phase"] == "ai_triage"]
    plain = [e for e in events if e["type"] is None and e["phase"] != "ai_triage"]
    assert (len(plain), len([e for e in events if e["type"] == "finding"]), len(ai)) == (50, 20, 20)
    assert (
        ai[0]["message"] == "ai 25"
        and ai[-1]["message"] == "ai 44"
        and plain[0]["message"] == "log 10"
    )


def test_diagnostics_prefers_the_per_scanner_record_and_always_has_semgrep(client, session_factory):
    scan_id = seed_scan(session_factory, None)
    diag = {
        "returncode": 0,
        "duration_s": 1.5,
        "timed_out": False,
        "killed_for_memory": False,
        "errors": [],
        "status": "ran",
        "skip_code": None,
        "files_scanned": 3,
        "jobs": 2,
    }
    with session_factory() as s:
        row = s.get(Scan, scan_id)
        row.diagnostics_json = json.dumps({"bandit": diag, "hooks": {}})
        row.summary_json = json.dumps(
            {**json.loads(row.summary_json), "scanner": {"bandit": {**diag, "jobs": 9}}}
        )
        s.commit()
    body = client.get(f"/api/scans/{scan_id}/diagnostics").json()
    assert (
        body["scanner"]["bandit"]["jobs"] == 2 and body["scanner"]["bandit"]["files_scanned"] == 3
    )
    semgrep = body["scanner"]["semgrep"]  # R43: keys and types, not an exact dict
    assert {
        "returncode",
        "duration_s",
        "timed_out",
        "killed_for_memory",
        "errors",
        "status",
    } <= set(semgrep)
    assert (
        semgrep["returncode"] is None and semgrep["errors"] == [] and semgrep["timed_out"] is False
    )


def test_detail_window_keeps_the_last_twenty_egress_events(client, session_factory):  # R72
    scan_id = seed_scan(session_factory, None, status="running")
    _events(session_factory, scan_id, plain=60, finding=0)
    rows = [
        EgressRow("net_ports", "info", f"tcp 10.0.0.5:{n} → open", f"10.0.0.5:{n}")
        for n in range(30)
    ]
    assert ScanEvents(session_factory, scan_id).egress(rows) == 30
    events = client.get(f"/api/scans/{scan_id}").json()["events"]
    plain = [e for e in events if e["type"] is None]
    egress = [e for e in events if e["type"] == "egress"]
    assert (len(plain), len(egress)) == (50, 20)
    assert plain[0]["message"] == "log 10" and plain[-1]["message"] == "log 59"
    assert [e["file"] for e in egress] == [f"10.0.0.5:{n}" for n in range(10, 30)]
    assert egress[0]["progress_pct"] is None and egress[0]["phase"] == "net_ports"
    assert [e["message"] for e in events][-21:-20] == ["log 59"]  # ordered by id
