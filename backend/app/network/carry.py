"""Carry triage forward between network scans of one `target_key` (spec §8.4, R64, plan
decision 3).

Network scans have no project: the previous scan is the latest other `done` scan with
`kind = 'network'` and the same `target_json.target_key`. Exact subject-fingerprint matches copy
`status` / `status_changed_at` for `CARRY_STATUSES`; an old `open`/`confirmed` row with no
match resolves only when its category `ran` in this scan and the phase that produces its rule
probed its port again (a skipped TLS phase proves nothing about a certificate). Attribute
changes only; the caller commits.
"""

import json
from collections.abc import Collection, Mapping
from datetime import datetime
from typing import Any

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.db.models import Finding, Scan
from app.findings.carry_forward import match_previous
from app.findings.statuses import CARRY_STATUSES, OPEN_STATUSES
from app.network.rules import RULE_PREFIX, RULES

NETWORK_KIND = "network"


def _loads(raw: object) -> dict[str, Any]:
    try:
        value = json.loads(raw) if isinstance(raw, str) else None
    except ValueError:
        return {}
    return value if isinstance(value, dict) else {}


def previous_scan_id(s: Session, scan_id: str, target_key: str) -> str | None:
    """The latest other `done` network scan of `target_key` (by `finished_at`, newest first)."""
    return s.scalars(
        select(Scan.id)
        .where(
            Scan.kind == NETWORK_KIND,
            Scan.status == "done",
            Scan.id != scan_id,
            func.json_extract(Scan.target_json, "$.target_key") == target_key,
        )
        .order_by(Scan.finished_at.desc().nulls_last(), Scan.created_at.desc(), Scan.id.desc())
        .limit(1)
    ).first()


def _rechecked(row: Finding, probed: Mapping[str, Collection[int]]) -> bool:
    rule = RULES.get(row.rule_id.removeprefix(RULE_PREFIX))
    if rule is None:
        return False
    port = _loads(row.evidence_json).get("port")
    return isinstance(port, int) and port in probed.get(rule.phase, ())


def apply(
    s: Session,
    scan_id: str,
    now: datetime,
    coverage: Mapping[str, str],
    probed: Mapping[str, Collection[int]],
) -> dict[str, Any]:
    """`{"previous_scan_id", "carried", "resolved"}` (M2's `summary.carry` shape).

    `probed` maps a phase name to the plan ports it probed again in this scan.
    """
    empty = {"previous_scan_id": None, "carried": 0, "resolved": 0}
    scan = s.get(Scan, scan_id)
    if scan is None or scan.kind != NETWORK_KIND:
        return empty
    target_key = _loads(scan.target_json).get("target_key")
    if not isinstance(target_key, str) or not target_key:
        return empty
    previous = previous_scan_id(s, scan_id, target_key)
    if previous is None:
        return empty
    new_rows = list(s.scalars(select(Finding).where(Finding.scan_id == scan_id)))
    old_rows = list(s.scalars(select(Finding).where(Finding.scan_id == previous)))
    mapping = match_previous(old_rows, new_rows)
    old_by_id = {row.id: row for row in old_rows}

    carried = 0
    for row in new_rows:
        old = old_by_id.get(mapping.get(row.id, -1))
        if old is None or old.fingerprint != row.fingerprint:
            continue  # only exact subject matches carry triage
        if old.status in CARRY_STATUSES:
            row.status = old.status
            row.status_changed_at = old.status_changed_at
            carried += 1

    matched_old = set(mapping.values())
    resolved = 0
    for old in old_rows:
        if (
            old.status in OPEN_STATUSES
            and old.resolved_at is None
            and old.id not in matched_old
            and coverage.get(old.category) == "ran"
            and _rechecked(old, probed)
        ):
            old.resolved_at = now
            resolved += 1
    return {"previous_scan_id": previous, "carried": carried, "resolved": resolved}
