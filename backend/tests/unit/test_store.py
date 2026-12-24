import json

import pytest
from sqlalchemy import select

from app.db.models import Finding, Scan
from app.db.session import SessionFactory, init_db, make_engine
from app.findings.fingerprint import assign_fingerprints, item_from_draft
from app.findings.normalize import _limit_note
from app.findings.store import persist_drafts
from app.jobs.cancel import ScanCancelled
from tests.unit.test_merge import d


@pytest.fixture
def sf(settings):
    settings.ensure_dirs()
    engine = make_engine(settings.db_path)
    init_db(engine)
    factory = SessionFactory(engine)
    with factory() as s:
        s.add(Scan(id="s1", mode="full", status="running", phase="bandit", progress_pct=20))
        s.commit()
    yield factory
    engine.dispose()


def rows(sf) -> list[Finding]:
    with sf() as s:
        return list(s.scalars(select(Finding).where(Finding.scan_id == "s1").order_by(Finding.id)))


def test_inserts_new_rows_with_v2_fingerprints_in_draft_order(sf):
    result = persist_drafts(
        sf, "s1", [d(ls=9, le=9, title="A"), d(rule="B102", ls=40, le=40, title="B")]
    )
    assert [f.title for f in result.inserted] == ["A", "B"] and result.merged == 0
    stored = rows(sf)
    assert [r.id for r in stored] == [f.id for f in result.inserted]
    assert all(r.fingerprint.startswith("2:") and r.status == "open" for r in stored)
    assert json.loads(stored[0].evidence_json)["tool"] == "bandit"
    assert stored[0].severity_static == "medium"


def test_a_later_semgrep_phase_merges_into_the_bandit_row(sf):
    (bandit,) = persist_drafts(sf, "s1", [d()]).inserted
    before = rows(sf)[0].fingerprint
    result = persist_drafts(sf, "s1", [d("semgrep", "s.sqli", 24, 26, severity="high")])
    assert (result.inserted, result.merged) == ([], 1)
    (row,) = rows(sf)
    ev = json.loads(row.evidence_json)
    assert (row.id, row.fingerprint, row.severity, ev["tools"]) == (
        bandit.id,
        before,
        "high",
        ["bandit", "semgrep"],
    )
    assert ev["merged"][0]["rule_id"] == "s.sqli" and ev["merged"][0]["fingerprint"].startswith(
        "2:"
    )


def test_counts_always_add_up(sf):
    drafts = [d(), d(title="dup"), d("semgrep", "s.a"), d("semgrep", "s.b"), d(file="b.py")]
    result = persist_drafts(sf, "s1", drafts)
    assert len(result.inserted) + result.merged == len(drafts) == 5 and len(result.inserted) == 2


def test_check_runs_before_and_during_the_merge_and_a_cancel_writes_nothing(sf):  # review M1
    calls = []
    persist_drafts(sf, "s1", [d(ls=n, le=n) for n in range(1, 451)], check=lambda: calls.append(1))
    assert len(calls) == 6  # once up front, then every MERGE_CHECK_EVERY (~101k comparisons)

    def cancel_mid_merge():
        calls.append(1)
        if len(calls) == 2:  # the first check inside the pairwise merge loop
            raise ScanCancelled()

    with sf() as s:
        s.query(Finding).delete()
        s.commit()
    calls.clear()
    with pytest.raises(ScanCancelled):
        persist_drafts(sf, "s1", [d(ls=n, le=n) for n in range(1, 451)], check=cancel_mid_merge)
    assert rows(sf) == []


def test_a_fingerprint_collision_gets_a_suffix_instead_of_failing(sf, caplog):
    draft = d()
    taken = assign_fingerprints([item_from_draft(draft)])[0]
    with sf() as s:  # same fingerprint, different file: no merge, but the UNIQUE key would clash
        s.add(
            Finding(
                scan_id="s1",
                fingerprint=taken,
                category="exposure",
                title="x",
                severity="low",
                confidence="low",
                source_tool="bandit",
                rule_id="B105",
                status="open",
                file="z.py",
            )
        )
        s.commit()
    assert len(persist_drafts(sf, "s1", [draft]).inserted) == 1
    assert rows(sf)[-1].fingerprint == taken + ".x1" and "collision" in caplog.text


def test_bandit_and_semgrep_limit_notes_are_both_kept(sf):  # review M3
    persist_drafts(sf, "s1", [_limit_note({("B602", "a.py"): 3}, 10)])
    persist_drafts(sf, "s1", [_limit_note({("r.x", "b.js"): 4}, 20, tool="semgrep")])
    assert [r.rule_id for r in rows(sf)] == [
        "vibescan.meta.findings_limit",
        "vibescan.meta.findings_limit.semgrep",
    ]
