"""Code-only filters (contract R65): non-code scans never feed project, dashboard, carry-forward,
retention or the code-scan pipeline."""

import os
import time
from datetime import UTC, datetime, timedelta

from app.db.models import Project, Scan
from app.findings.carry_forward import CarryResult, carry_forward
from app.jobs import cleanup
from app.jobs.cancel import CancelToken
from app.jobs.pipeline import run_scan
from app.projects.store import latest_done_scan_ids, project_out
from tests.seed import NOW, seed_finding, seed_project, seed_scan


def test_dashboard_numbers_ignore_non_code_scans(client, session_factory):
    sid = seed_scan(session_factory, None, kind="email", target={"label": "Email · shop.dev"})
    seed_finding(
        session_factory,
        sid,
        fingerprint="s:1",
        status="fixed",
        status_changed_at=datetime.now(UTC),
        category="email_auth",
        source_tool="email",
    )
    body = client.get("/api/stats/overview").json()
    assert body["has_scans"] is False and body["fixed_last_7_days"] == 0
    assert body["projects"]["count"] == 0


def test_project_numbers_never_include_a_non_code_scan(session_factory):
    pid = seed_project(session_factory, "shop")
    code = seed_scan(session_factory, pid, created_at=NOW - timedelta(hours=1))
    seed_scan(session_factory, pid, kind="network", target={"label": "nas"}, created_at=NOW)
    with session_factory() as s:
        assert latest_done_scan_ids(s) == {pid: code}
        assert project_out(s, s.get(Project, pid))["scan_count"] == 1


def test_carry_forward_never_reads_or_writes_a_non_code_scan(session_factory):
    pid = seed_project(session_factory, "shop")
    old = seed_scan(
        session_factory,
        pid,
        kind="network",
        target={"label": "nas"},
        created_at=NOW - timedelta(hours=1),
    )
    seed_finding(session_factory, old, fingerprint="fp1", status="dismissed")
    new = seed_scan(session_factory, pid, created_at=NOW)
    seed_finding(session_factory, new, fingerprint="fp1")
    with session_factory() as s:
        assert carry_forward(s, new, NOW, {"injection": "ran"}, scanners={}) == CarryResult(
            None, 0, 0
        )
        assert carry_forward(s, old, NOW, {"injection": "ran"}, scanners={}) == CarryResult(
            None, 0, 0
        )


def test_orphan_sweep_ignores_queued_non_code_scans(settings, session_factory):
    seed_scan(
        session_factory, None, kind="email", status="queued", target={"label": "Email · shop.dev"}
    )
    orphan = settings.ws_dir / "deadbeef"
    orphan.mkdir(parents=True)
    old = time.time() - 2 * 3600
    os.utime(orphan, (old, old))
    assert cleanup._sweep_orphan_workspaces(session_factory, settings, time.time(), None) == 1
    assert not orphan.exists()


def test_run_scan_leaves_a_non_code_row_untouched(session_factory, settings):
    sid = seed_scan(session_factory, None, kind="network", status="queued", target={"label": "nas"})
    run_scan(sid, session_factory, settings, CancelToken())
    with session_factory() as s:
        scan = s.get(Scan, sid)
        assert (scan.status, scan.started_at, scan.phase) == ("queued", None, "queued")
