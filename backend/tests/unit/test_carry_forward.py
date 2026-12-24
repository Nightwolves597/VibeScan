import json
from datetime import timedelta
from types import SimpleNamespace

import pytest
from sqlalchemy import select

from app.db.models import Finding
from app.db.session import SessionFactory, init_db, make_engine
from app.findings import carry_forward as carry_forward_mod
from app.findings.carry_forward import CarryResult, carry_forward, match_previous
from app.findings.fingerprint import FpItem, assign_fingerprints
from tests.seed import NOW, seed_finding, seed_project, seed_scan

T1 = NOW - timedelta(days=2)
RAN = {"injection": "ran", "exposure": "ran"}
BOTH_RAN = {"bandit": None, "semgrep": None}  # file lists not known: tool check only


@pytest.fixture
def sf(settings):
    settings.ensure_dirs()
    engine = make_engine(settings.db_path)
    init_db(engine)
    yield SessionFactory(engine)
    engine.dispose()


def _run(sf, scan_id, coverage=RAN, scanners=BOTH_RAN) -> CarryResult:
    with sf() as s:
        result = carry_forward(s, scan_id, NOW, coverage, scanners=scanners)
        s.commit()
    return result


def _rows(sf, scan_id) -> dict[str, Finding]:
    with sf() as s:
        return {
            f.fingerprint: f for f in s.scalars(select(Finding).where(Finding.scan_id == scan_id))
        }


def _pair(sf, prev_statuses: dict[str, str], new_fps: list[str], **prev_kw):
    pid = seed_project(sf, "p")
    prev = seed_scan(sf, pid, created_at=NOW - timedelta(days=3), **prev_kw)
    for fp, status in prev_statuses.items():
        seed_finding(sf, prev, fingerprint=fp, status=status, status_changed_at=T1)
    new = seed_scan(sf, pid, status="running", grade=None, created_at=NOW)
    for fp in new_fps:
        seed_finding(sf, new, fingerprint=fp)
    return pid, prev, new


def test_matching_fingerprints_copy_triage_statuses_but_never_fixed(sf):
    prev = {
        "a": "false_positive",
        "b": "accepted_risk",
        "c": "dismissed",
        "d": "fixed",
        "e": "confirmed",
        "f": "open",
    }
    _, prev_id, new = _pair(sf, prev, list(prev))
    result = _run(sf, new)
    rows = _rows(sf, new)
    assert result == CarryResult(prev_id, 3, 0)
    for fp in "abc":
        assert rows[fp].status == prev[fp] and rows[fp].status_changed_at == T1
    for fp in "def":
        assert rows[fp].status == "open" and rows[fp].status_changed_at is None


def test_absent_open_and_confirmed_findings_get_resolved_at(sf):
    prev = {"x": "open", "y": "confirmed", "z": "false_positive", "w": "fixed"}
    _, prev_id, new = _pair(sf, prev, ["other"])
    assert _run(sf, new).resolved == 2
    rows = _rows(sf, prev_id)
    assert rows["x"].resolved_at == NOW and rows["y"].resolved_at == NOW
    assert rows["z"].resolved_at is None and rows["w"].resolved_at is None


def test_rescan_does_not_resolve_findings_in_categories_that_did_not_run(sf):
    pid = seed_project(sf, "p")
    prev = seed_scan(sf, pid, created_at=NOW - timedelta(days=1))
    seed_finding(sf, prev, fingerprint="inj", category="injection")
    seed_finding(sf, prev, fingerprint="exp", category="exposure")
    new = seed_scan(sf, pid, status="running", grade=None)
    assert _run(sf, new, {"injection": "skipped", "exposure": "n/a"}).resolved == 0
    assert _run(sf, new, {"injection": "ran", "exposure": "partial"}).resolved == 1
    rows = _rows(sf, prev)
    assert rows["inj"].resolved_at == NOW and rows["exp"].resolved_at is None


def test_no_previous_scan_or_no_project_is_a_noop(sf):
    pid = seed_project(sf, "p")
    only = seed_scan(sf, pid, status="running", grade=None)
    assert _run(sf, only) == CarryResult(None, 0, 0)
    loose = seed_scan(sf, None, status="running", grade=None)
    assert _run(sf, loose) == CarryResult(None, 0, 0)


def test_previous_scans_that_are_not_done_are_skipped(sf):
    pid = seed_project(sf, "p")
    done = seed_scan(sf, pid, created_at=NOW - timedelta(days=5))
    seed_finding(sf, done, fingerprint="a", status="accepted_risk")
    for n, status in enumerate(("failed", "cancelled", "running")):
        other = seed_scan(
            sf, pid, status=status, grade=None, created_at=NOW - timedelta(days=4 - n)
        )
        seed_finding(sf, other, fingerprint="a", status="dismissed")
    new = seed_scan(sf, pid, status="running", grade=None)
    seed_finding(sf, new, fingerprint="a")
    assert _run(sf, new).previous_scan_id == done
    assert _rows(sf, new)["a"].status == "accepted_risk"


def test_previous_is_the_latest_finished_done_scan(sf):
    pid = seed_project(sf, "p")
    early = seed_scan(
        sf, pid, created_at=NOW - timedelta(days=5), finished_at=NOW - timedelta(days=1)
    )
    late = seed_scan(
        sf, pid, created_at=NOW - timedelta(days=3), finished_at=NOW - timedelta(days=2)
    )
    seed_finding(sf, early, fingerprint="a", status="dismissed")
    seed_finding(sf, late, fingerprint="a", status="false_positive")
    new = seed_scan(sf, pid, status="running", grade=None)
    seed_finding(sf, new, fingerprint="a")
    assert _run(sf, new).previous_scan_id == early
    assert _rows(sf, new)["a"].status == "dismissed"


def test_other_projects_are_ignored(sf):
    other = seed_project(sf, "other")
    theirs = seed_scan(sf, other, created_at=NOW - timedelta(days=1))
    seed_finding(sf, theirs, fingerprint="a", status="dismissed")
    mine = seed_scan(sf, seed_project(sf, "mine"), status="running", grade=None)
    seed_finding(sf, mine, fingerprint="a")
    assert _run(sf, mine) == CarryResult(None, 0, 0)
    assert _rows(sf, theirs)["a"].resolved_at is None


CTX = ["def f(q):", "cur.execute(q)", "return rows"]


def fp(line=2, file="app.py", before="def f(q):", code="cur.execute(q)") -> str:
    first = max(1, line - 10)
    ctx = ("# pad",) * (line - first - 1) + (before, code, "return rows")
    return assign_fingerprints([FpItem("bandit", "B608", file, line, line, ctx, code)])[0]


def seed_at(sf, scan_id, *, line=2, file="app.py", status="open", fingerprint=None, evidence=None):
    first = max(1, line - 10)
    ctx = ["# pad"] * (line - first - 1) + CTX
    return seed_finding(
        sf,
        scan_id,
        fingerprint=fingerprint or fp(line, file),
        status=status,
        file=file,
        line_start=line,
        line_end=line,
        snippet="cur.execute(q)",
        context=ctx,
        evidence=evidence or {"tool": "bandit"},
    )


def scans(sf):
    pid = seed_project(sf, "p")
    return (
        seed_scan(sf, pid, created_at=NOW - timedelta(days=3)),
        seed_scan(sf, pid, status="running", created_at=NOW),
    )


def status_of(sf, finding_id):
    with sf() as s:
        return s.get(Finding, finding_id).status, s.get(Finding, finding_id).resolved_at


def test_moved_code_carries_through_the_exact_tier(sf):
    old, new = scans(sf)
    seed_at(sf, old, line=2, status="false_positive")
    moved = seed_at(sf, new, line=12)
    result = _run(sf, new)
    assert status_of(sf, moved)[0] == "false_positive"
    assert (result.carried, result.matched_exact) == (1, 1)


def test_a_v1_old_row_matches_its_recomputed_v2_value(sf):
    old, new = scans(sf)
    seed_at(sf, old, status="accepted_risk", fingerprint="e" * 40)
    row = seed_at(sf, new)
    assert _run(sf, new).matched_exact == 1 and status_of(sf, row)[0] == "accepted_risk"


def test_the_base_tier_matches_when_a_lone_duplicate_disappears(sf):
    old, new = scans(sf)
    seed_at(sf, old, status="false_positive", fingerprint=fp() + ".1a2b3c4d")
    row = seed_at(sf, new)
    result = _run(sf, new)
    assert status_of(sf, row)[0] == "false_positive" and result.matched_base == 1


def test_an_alias_from_evidence_merged_matches(sf):
    old, new = scans(sf)
    seed_at(sf, old, status="dismissed", fingerprint="2:" + "9" * 32)
    row = seed_at(
        sf,
        new,
        evidence={
            "tool": "bandit",
            "tools": ["bandit", "semgrep"],
            "merged": [{"tool": "semgrep", "fingerprint": "2:" + "9" * 32}],
        },
    )
    _run(sf, new)
    assert status_of(sf, row)[0] == "dismissed"


def test_an_old_row_matches_at_most_one_new_row(sf):
    old, new = scans(sf)
    seed_at(sf, old, status="false_positive")
    a, b = seed_at(sf, new), seed_at(sf, new, fingerprint=fp() + ".x1")
    _run(sf, new)
    assert sorted([status_of(sf, a)[0], status_of(sf, b)[0]]) == ["false_positive", "open"]


def test_unmatched_old_rows_resolve_only_when_their_category_ran(sf):
    old, new = scans(sf)
    gone = seed_at(sf, old, line=5, fingerprint="2:" + "1" * 32)
    _run(sf, new, coverage={"injection": "partial"})
    assert status_of(sf, gone)[1] is None
    _run(sf, new, coverage={"injection": "ran"})
    assert status_of(sf, gone)[1] is not None


def test_ai_suggestions_are_never_resolved(sf):  # R33
    old, new = scans(sf)
    ai = seed_finding(sf, old, fingerprint="2:" + "7" * 32, source_tool="ai", rule_id="ai.review")
    assert _run(sf, new, coverage={"injection": "ran"}).resolved == 0
    assert status_of(sf, ai)[1] is None


def row(id_, line=2, file="app.py", *, fingerprint=None, evidence=None):
    first = max(1, line - 10)
    ctx = ["# pad"] * (line - first - 1) + CTX
    return SimpleNamespace(
        id=id_,
        fingerprint=fingerprint or fp(line, file),
        source_tool="bandit",
        rule_id="B608",
        file=file,
        line_start=line,
        line_end=line,
        snippet="cur.execute(q)",
        context_json=json.dumps(ctx),
        evidence_json=json.dumps(evidence or {}),
        category="injection",
    )


def test_match_previous_is_pure_and_maps_new_ids_to_old_ids():  # R41
    old = [row(1), row(3, file="utils.py")]
    new = [row(10, line=12), row(12, file="helpers.py")]
    assert match_previous(old, new) == {10: 1, 12: 3}  # exact tier, then content tier
    twins = [row(4, file="a.py"), row(5, file="b.py")]
    assert match_previous(twins, [row(13, file="c.py"), row(14, file="d.py")]) == {}
    assert match_previous([], new) == {} and match_previous(old, []) == {}


def test_carry_forward_matches_only_through_match_previous(sf, monkeypatch):  # R41
    old, new = scans(sf)
    seed_at(sf, old, status="false_positive")
    moved = seed_at(sf, new, line=12)
    monkeypatch.setattr(carry_forward_mod, "match_previous_counted", lambda o, n: ({}, {}))
    assert _run(sf, new).carried == 0 and status_of(sf, moved)[0] == "open"


def test_renamed_file_keeps_triage_through_the_content_tier(sf):  # Review Focus 4
    old, new = scans(sf)
    before = seed_at(sf, old, file="utils.py", status="false_positive")
    after = seed_at(sf, new, file="helpers.py")
    result = _run(sf, new)
    assert status_of(sf, after)[0] == "false_positive" and status_of(sf, before)[1] is None
    assert (result.matched_content, result.resolved) == (1, 0)


def _gone(sf, old, *, source_tool="semgrep", file="web/x.js", tools=None, digit="4"):
    evidence = {"tool": source_tool} | ({"tools": tools} if tools else {})
    return seed_finding(
        sf,
        old,
        fingerprint="2:" + digit * 32,
        source_tool=source_tool,
        rule_id="x.y",
        file=file,
        evidence=evidence,
    )


def test_a_rescan_without_semgrep_does_not_resolve_semgrep_findings(sf):  # R44
    old, new = scans(sf)
    gone = _gone(sf, old)
    assert _run(sf, new, scanners={"bandit": {"app.py"}}).resolved == 0
    assert status_of(sf, gone)[1] is None
    assert _run(sf, new, scanners={"bandit": {"app.py"}, "semgrep": {"web/x.js"}}).resolved == 1


def test_a_corroborated_finding_resolves_only_if_a_tool_that_ran_reported_it(sf):  # R44
    old, new = scans(sf)
    both = _gone(sf, old, file="app.py", tools=["bandit", "semgrep"])
    alone = _gone(sf, old, file="app.py", tools=["semgrep"], digit="3")
    assert _run(sf, new, scanners={"bandit": {"app.py"}}).resolved == 1
    assert status_of(sf, both)[1] == NOW and status_of(sf, alone)[1] is None


def test_a_file_the_rescan_did_not_scan_is_not_resolved(sf):  # R44
    old, new = scans(sf)
    gone = seed_at(sf, old, line=5, fingerprint="2:" + "5" * 32)  # bandit, app.py
    assert _run(sf, new, scanners={"bandit": {"other.py"}}).resolved == 0
    assert status_of(sf, gone)[1] is None
    assert _run(sf, new, scanners={"bandit": {"app.py", "other.py"}}).resolved == 1


def test_analyzer_rows_still_resolve_on_category_alone(sf):  # R44
    old, new = scans(sf)
    meta = seed_finding(
        sf, old, fingerprint="2:" + "6" * 32, source_tool="analyzer", category="exposure"
    )
    assert _run(sf, new, scanners={}).resolved == 1
    assert status_of(sf, meta)[1] == NOW
