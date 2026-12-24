"""Finding persistence: `persist_drafts`, `persist_subject_drafts` and their result types.

One transaction per call: exact duplicates are dropped, new drafts merge into stored rows and
into each other across tools, and every new row gets a v2 fingerprint (spec 6.4, 7.2).
File-less network and email rows are keyed by `evidence["subject"]` instead (contract R67).
"""

import hashlib
import json
import logging
from collections.abc import Callable
from dataclasses import dataclass

from sqlalchemy import select
from sqlalchemy.orm import Session, sessionmaker

from app.db.models import Finding
from app.findings.dedupe import ExistingRow, combine, dedupe_exact, merge_drafts
from app.findings.fingerprint import assign_fingerprints, item_from_draft
from app.findings.schema import FindingDraft

log = logging.getLogger(__name__)

COLLISION_SUFFIX = ".x"  # appended with a counter when a fingerprint is already taken


@dataclass(frozen=True)
class StoredFinding:
    id: int
    title: str
    severity: str
    category: str
    file: str | None
    line_start: int | None
    source_tool: str
    rule_id: str


@dataclass(frozen=True)
class PersistResult:
    inserted: list[StoredFinding]  # new rows, in draft order
    merged: int  # drafts folded into rows that already existed


def _evidence(raw: str | None) -> dict:
    try:
        value = json.loads(raw) if raw else {}
    except ValueError:
        return {}
    return value if isinstance(value, dict) else {}


def _existing(row: Finding) -> ExistingRow:
    return ExistingRow(
        id=row.id,
        source_tool=row.source_tool,
        rule_id=row.rule_id,
        file=row.file,
        category=row.category,
        line_start=row.line_start,
        line_end=row.line_end,
        severity=row.severity,
        severity_static=row.severity_static,
        confidence=row.confidence,
        cwe=row.cwe,
        title=row.title,
        evidence=_evidence(row.evidence_json),
        fingerprint=row.fingerprint,
    )


def _free_fingerprint(fp: str, used: set[str]) -> str:
    if fp in used:
        n = 1
        while f"{fp}{COLLISION_SUFFIX}{n}" in used:
            n += 1
        log.warning("fingerprint collision in scan; stored with suffix %s%d", COLLISION_SUFFIX, n)
        fp = f"{fp}{COLLISION_SUFFIX}{n}"
    used.add(fp)
    return fp


def persist_drafts(
    sf: sessionmaker[Session],
    scan_id: str,
    drafts: list[FindingDraft],
    *,
    check: Callable[[], None] | None = None,
) -> PersistResult:
    """Store `drafts` for a scan in one transaction.

    Exact duplicates and drafts that merge into another issue count as merged;
    `len(inserted) + merged == len(drafts)`. Stored rows keep their fingerprint and AI columns.
    """
    if check is not None:
        check()
    with sf() as s:
        stored = list(s.scalars(select(Finding).where(Finding.scan_id == scan_id)))
        by_id = {r.id: r for r in stored}
        existing = [_existing(r) for r in stored]
        seen = {(e.source_tool, e.rule_id, e.file, e.line_start, e.line_end) for e in existing}
        kept = [
            x
            for x in dedupe_exact(drafts)
            if (x.source_tool, x.rule_id, x.file, x.line_start, x.line_end) not in seen
        ]
        plan = merge_drafts(existing, kept, check=check)
        fps = assign_fingerprints([item_from_draft(x) for x in kept])
        fp_of = {id(x): fp for x, fp in zip(kept, fps, strict=True)}
        used = {r.fingerprint for r in stored}

        created: list[Finding] = []
        for group in plan.groups:
            combined = combine(group.primary, group.members, [fp_of[id(m)] for m in group.members])
            primary = group.primary
            if isinstance(primary, ExistingRow):
                row = by_id[primary.id]
                row.severity = combined.severity
                row.severity_static = combined.severity_static
                row.confidence = combined.confidence
                row.cwe = combined.cwe
                row.evidence_json = json.dumps(combined.evidence)
                continue
            row = Finding(
                scan_id=scan_id,
                fingerprint=_free_fingerprint(fp_of[id(primary)], used),
                category=primary.category,
                title=primary.title,
                severity=combined.severity,
                severity_static=combined.severity_static,
                severity_ai=None,
                confidence=combined.confidence,
                cwe=combined.cwe,
                owasp=primary.owasp,
                file=primary.file,
                line_start=primary.line_start,
                line_end=primary.line_end,
                snippet=primary.snippet,
                context_json=json.dumps(primary.context),
                evidence_json=json.dumps(combined.evidence),
                remediation=primary.remediation,
                source_tool=primary.source_tool,
                rule_id=primary.rule_id,
                ai_verdict=None,
                ai_json=None,
                grounded=None,
                status="open",
                note=None,
            )
            s.add(row)
            created.append(row)
        s.flush()  # assigns the ids the StoredFinding rows carry
        inserted = [
            StoredFinding(
                id=r.id,
                title=r.title,
                severity=r.severity,
                category=r.category,
                file=r.file,
                line_start=r.line_start,
                source_tool=r.source_tool,
                rule_id=r.rule_id,
            )
            for r in created
        ]
        s.commit()
    return PersistResult(inserted=inserted, merged=len(drafts) - len(inserted))


# -- subject-keyed findings (contract R67) ---------------------------------------------------

SUBJECT_TOOLS = ("network", "email")
SUBJECT_MAX = 300
SUBJECT_FP_PREFIX = "s:"
_SUBJECT_CHECK_EVERY = 200


def subject_fingerprint(source_tool: str, rule_id: str, subject: str) -> str:
    raw = f"{source_tool}\x1f{rule_id}\x1f{subject}".encode()
    return SUBJECT_FP_PREFIX + hashlib.sha1(raw).hexdigest()


def clamp_subject(subject: str) -> str:
    """A subject over SUBJECT_MAX characters becomes `subject[:259] + "#" + sha1(subject)`,
    exactly SUBJECT_MAX long and still unique per full subject (R94); shorter ones are kept."""
    if len(subject) <= SUBJECT_MAX:
        return subject
    tail = "#" + hashlib.sha1(subject.encode()).hexdigest()
    return subject[: SUBJECT_MAX - len(tail)] + tail


def _subject_of(draft: FindingDraft) -> str:
    if draft.source_tool not in SUBJECT_TOOLS:
        raise ValueError("subject drafts need source_tool network or email")
    subject = draft.evidence.get("subject") if isinstance(draft.evidence, dict) else None
    if not isinstance(subject, str) or not subject:
        raise ValueError("evidence.subject must be a non-empty string")
    return clamp_subject(subject)


def persist_subject_drafts(
    sf: sessionmaker[Session],
    scan_id: str,
    drafts: list[FindingDraft],
    *,
    check: Callable[[], None] | None = None,
) -> PersistResult:
    """Store file-less `network`/`email` drafts for a scan in one transaction.

    A draft whose `(source_tool, rule_id, evidence["subject"])` is already stored in the scan,
    or came earlier in `drafts`, counts as merged (the first one wins); there is no cross-tool
    merge and no context read. A subject over SUBJECT_MAX characters is shortened by
    `clamp_subject` before the dedupe, the fingerprint and `evidence["subject"]` (R94). Every
    draft is validated before anything is written (ValueError).
    `len(inserted) + merged == len(drafts)`.
    """
    subjects = [_subject_of(d) for d in drafts]
    if check is not None:
        check()
    with sf() as s:
        stored = list(s.scalars(select(Finding).where(Finding.scan_id == scan_id)))
        seen = {
            (r.source_tool, r.rule_id, _evidence(r.evidence_json).get("subject")) for r in stored
        }
        used = {r.fingerprint for r in stored}
        created: list[Finding] = []
        for n, (draft, subject) in enumerate(zip(drafts, subjects, strict=True), start=1):
            if check is not None and n % _SUBJECT_CHECK_EVERY == 0:
                check()
            key = (draft.source_tool, draft.rule_id, subject)
            if key in seen:
                continue
            seen.add(key)
            fp = subject_fingerprint(draft.source_tool, draft.rule_id, subject)
            row = Finding(
                scan_id=scan_id,
                fingerprint=_free_fingerprint(fp, used),
                category=draft.category,
                title=draft.title,
                severity=draft.severity,
                severity_static=draft.severity_static or draft.severity,
                severity_ai=None,
                confidence=draft.confidence,
                cwe=draft.cwe,
                owasp=draft.owasp,
                file=draft.file,
                line_start=draft.line_start,
                line_end=draft.line_end,
                snippet=draft.snippet,
                context_json=json.dumps(draft.context),
                evidence_json=json.dumps({**draft.evidence, "subject": subject}),
                remediation=draft.remediation,
                source_tool=draft.source_tool,
                rule_id=draft.rule_id,
                ai_verdict=None,
                ai_json=None,
                grounded=None,
                status="open",
                note=None,
            )
            s.add(row)
            created.append(row)
        s.flush()  # assigns the ids the StoredFinding rows carry
        inserted = [
            StoredFinding(
                id=r.id,
                title=r.title,
                severity=r.severity,
                category=r.category,
                file=r.file,
                line_start=r.line_start,
                source_tool=r.source_tool,
                rule_id=r.rule_id,
            )
            for r in created
        ]
        s.commit()
    return PersistResult(inserted=inserted, merged=len(drafts) - len(inserted))
