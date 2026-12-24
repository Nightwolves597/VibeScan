"""Shared builders for AI tests: a database, a scan and findings; upload/scan/wait helpers."""

import itertools
import json
import time
from collections.abc import Callable
from datetime import datetime
from pathlib import Path

from sqlalchemy.orm import Session, sessionmaker

from app.ai.client import AiTimeouts
from app.ai.runs import TERMINAL_STATES, latest_run
from app.config import Settings
from app.db.models import AiRun, Finding, Project, Scan
from app.db.session import SessionFactory, init_db, make_engine

SUMMARY = {
    "coverage": {"injection": "ran"},
    "scanner_errors": [],
    "scanner": {},
    "ai": {},
    "files_scanned": 1,
    "coverage_reasons": {},
}

_counter = itertools.count(1)


def make_db(settings: Settings) -> sessionmaker[Session]:
    settings.ensure_dirs()
    engine = make_engine(settings.db_path)
    init_db(engine)
    return SessionFactory(engine)


def add_scan(
    sf: sessionmaker[Session],
    scan_id: str = "s1",
    *,
    project_id: str | None = None,
    status: str = "done",
    mode: str = "full",
    ai_options: dict | None = None,
    workspace: str | None = None,
    finished_at: datetime | None = None,
    diagnostics: dict | None = None,
) -> str:
    with sf() as s:
        if project_id is not None and s.get(Project, project_id) is None:
            s.add(Project(id=project_id, name=project_id))
            s.flush()
        scan = Scan(
            id=scan_id,
            mode=mode,
            status=status,
            phase=status,
            progress_pct=100 if status == "done" else 0,
            workspace_path=workspace,
            summary_json=json.dumps(SUMMARY) if status == "done" else "{}",
            project_id=project_id,
            finished_at=finished_at,
            diagnostics_json=json.dumps(diagnostics or {}),
        )
        if ai_options is not None:
            scan.ai_options_json = json.dumps(ai_options)
        s.add(scan)
        s.commit()
    return scan_id


def add_finding(sf: sessionmaker[Session], scan_id: str = "s1", **overrides) -> int:
    n = next(_counter)
    values = {
        "scan_id": scan_id,
        "fingerprint": f"fp-{n}",
        "category": "injection",
        "title": "SQL built from request data",
        "severity": "high",
        "confidence": "high",
        "file": "app.py",
        "line_start": 12,
        "line_end": 13,
        "snippet": "q = 'SELECT ' + name",
        "source_tool": "bandit",
        "rule_id": "B608",
    }
    values.update(overrides)
    with sf() as s:
        finding = Finding(**values)
        s.add(finding)
        s.commit()
        return finding.id


# -- integration helpers (real app, real pipeline, fake Ollama) --------------------------------

FAST = AiTimeouts(connect=0.5, read=1, write=1, pool=1, total=3, warmup=3)
WARMUP_OK = '{"notes": [{"ref": 1, "explanation": "e", "fix": "f"}], "findings": []}'
POLL_S = 0.05


def start_scan(client, archive: Path, *, ai: bool = True) -> str:
    """Upload ``archive`` and start a full scan with both AI passes on (or off); the scan id."""
    with archive.open("rb") as fh:
        up = client.post("/api/uploads", files={"file": (archive.name, fh, "application/zip")})
    assert up.status_code == 201, up.text
    body = {
        "upload_id": up.json()["upload_id"],
        "mode": "full",
        "ai": {"triage": ai, "review": ai},
    }
    r = client.post("/api/scans", json=body)
    assert r.status_code == 202, r.text
    return r.json()["scan_id"]


def wait_until(predicate: Callable[[], bool], timeout: float = 10) -> None:
    deadline = time.monotonic() + timeout
    while not predicate():
        if time.monotonic() >= deadline:
            raise AssertionError(f"condition not met within {timeout}s")
        time.sleep(POLL_S)


def wait_for_ai(sf: sessionmaker[Session], scan_id: str, timeout: float = 30) -> AiRun:
    """The scan's newest ``ai_runs`` row once its status is terminal."""
    deadline = time.monotonic() + timeout
    run: AiRun | None = None
    while True:
        with sf() as s:
            run = latest_run(s, scan_id)
        if run is not None and run.status in TERMINAL_STATES:
            return run
        if time.monotonic() >= deadline:
            seen = None if run is None else (run.id, run.status, run.reason, run.phase)
            raise AssertionError(f"AI run of {scan_id} not finished in {timeout}s: {seen}")
        time.sleep(POLL_S)


def scan_row(sf: sessionmaker[Session], scan_id: str) -> dict:
    """The scan columns the AI must never touch."""
    with sf() as s:
        scan = s.get(Scan, scan_id)
        assert scan is not None
        return {
            "status": scan.status,
            "phase": scan.phase,
            "progress_pct": scan.progress_pct,
            "finished_at": scan.finished_at,
            "error_text": scan.error_text,
        }
