"""`persist_subject_drafts`: file-less findings keyed by `evidence["subject"]` (contract R67)."""

import hashlib
import json

import pytest
from sqlalchemy import func, select

from app.db.models import Finding
from app.findings.schema import FindingDraft
from app.findings.store import clamp_subject, persist_subject_drafts, subject_fingerprint
from app.jobs.cancel import ScanCancelled
from tests.seed import seed_scan


def draft(subject="shop.dev", rule="vibescan.email.spf.missing", tool="email", **evidence):
    return FindingDraft(
        category="email_auth",
        title=f"No SPF record for {subject}",
        severity="high",
        confidence="high",
        cwe="CWE-290",
        owasp="A05:2021",
        file=None,
        line_start=None,
        line_end=None,
        snippet=f"(no record at {subject})",
        context=[],
        evidence={"subject": subject, **evidence},
        remediation="Why.\n\nFix.",
        source_tool=tool,
        rule_id=rule,
    )


@pytest.fixture
def scan_id(session_factory):
    return seed_scan(
        session_factory,
        None,
        kind="email",
        status="running",
        target={"label": "Email · shop.dev", "domains": ["shop.dev", "b.dev"]},
    )


def test_the_fingerprint_is_the_contract_formula():
    raw = b"network\x1fvibescan.net.db_port_exposed\x1fnas.local:5432"
    assert subject_fingerprint("network", "vibescan.net.db_port_exposed", "nas.local:5432") == (
        "s:" + hashlib.sha1(raw).hexdigest()
    )


def test_one_rule_on_two_subjects_is_two_rows(session_factory, scan_id):
    result = persist_subject_drafts(session_factory, scan_id, [draft("shop.dev"), draft("b.dev")])
    assert len(result.inserted) == 2 and result.merged == 0
    with session_factory() as s:
        rows = s.scalars(
            select(Finding).where(Finding.scan_id == scan_id).order_by(Finding.id)
        ).all()
    assert [r.fingerprint for r in rows] == [
        subject_fingerprint("email", "vibescan.email.spf.missing", "shop.dev"),
        subject_fingerprint("email", "vibescan.email.spf.missing", "b.dev"),
    ]
    assert [(r.file, r.line_start, r.status, r.context_json) for r in rows] == [
        (None, None, "open", "[]")
    ] * 2
    assert json.loads(rows[0].evidence_json)["subject"] == "shop.dev"


def test_repeats_in_the_batch_and_in_the_scan_count_as_merged(session_factory, scan_id):
    persist_subject_drafts(session_factory, scan_id, [draft("shop.dev")])
    again = persist_subject_drafts(
        session_factory, scan_id, [draft("shop.dev"), draft("b.dev"), draft("b.dev")]
    )
    assert [r.title for r in again.inserted] == ["No SPF record for b.dev"] and again.merged == 2


@pytest.mark.parametrize(
    "bad",
    [
        draft(subject=""),
        draft(tool="bandit"),
        FindingDraft(**{**vars(draft()), "evidence": {}}),
    ],
)
def test_drafts_without_a_valid_subject_or_tool_are_refused(session_factory, scan_id, bad):
    with pytest.raises(ValueError):
        persist_subject_drafts(session_factory, scan_id, [draft("ok.dev"), bad])
    with session_factory() as s:
        assert s.scalar(select(func.count()).select_from(Finding)) == 0


def test_a_long_subject_is_shortened_not_refused(session_factory, scan_id):
    long_a, long_b = "x" * 400, "x" * 300 + "y" * 100
    result = persist_subject_drafts(session_factory, scan_id, [draft(long_a), draft(long_b)])
    assert len(result.inserted) == 2
    short = clamp_subject(long_a)
    assert (
        short == "x" * 259 + "#" + hashlib.sha1(long_a.encode()).hexdigest() and len(short) == 300
    )
    with session_factory() as s:
        row = s.scalars(
            select(Finding).where(Finding.scan_id == scan_id).order_by(Finding.id)
        ).first()
    assert json.loads(row.evidence_json)["subject"] == short
    assert row.fingerprint == subject_fingerprint("email", "vibescan.email.spf.missing", short)
    assert clamp_subject("ok.dev") == "ok.dev"


def test_check_runs_before_anything_is_written(session_factory, scan_id):
    def stop():
        raise ScanCancelled()

    with pytest.raises(ScanCancelled):
        persist_subject_drafts(session_factory, scan_id, [draft()], check=stop)
    with session_factory() as s:
        assert s.scalar(select(func.count()).select_from(Finding)) == 0
