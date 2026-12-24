"""The `email_scan` job (spec §9, contract R62/R86/R102): read or look up, evaluate, summarise.

`run_email_scan` is the scan-owning job of the `email` kind; its key is the scan id. It starts
with the R86 conditional `queued -> running` update, reads the pasted text (pasted mode) or
asks this PC's resolver through `live.run_live` (live mode), evaluates every domain with the
same pure evaluator, stores the findings by subject (R67), carries triage over from the last
done check of the same domain, and writes the summary in one commit. All database work runs in
a worker thread. A cancel deletes the scan's findings and finishes the row `cancelled` in one
transaction; any other exception propagates to the runner, which fails the row (Plan
decision 6).
"""

import asyncio
import dataclasses
import json
import logging
from collections.abc import Callable, Mapping, Sequence
from typing import Any

from sqlalchemy import delete, exists, func, literal, select, update
from sqlalchemy.orm import Session, sessionmaker

from app import netpolicy
from app.db.models import Finding, Scan, ScanEvent, utcnow
from app.db.settings_store import read_settings
from app.email import live
from app.email.dkim import UNNAMED
from app.email.evaluate import (
    DomainResult,
    any_evaluated,
    coverage_for,
    drafts_for,
    email_block,
    evaluate_domain,
)
from app.email.headers import HeaderFacts, header_selectors, parse_headers
from app.email.kind import LIVE_HARD_OFF
from app.email.model import Observations, RecordType
from app.email.paste import PasteResult, found_types, parse_paste
from app.findings.carry_forward import match_previous
from app.findings.schema import FindingDraft
from app.findings.scoring import SEVERITY_ORDER, compute_summary, grade_for
from app.findings.statuses import CARRY_STATUSES
from app.findings.store import persist_subject_drafts
from app.jobs.cancel import SHUTDOWN, ScanCancelled
from app.jobs.events import ScanEvents
from app.jobs.hooks import JobContext
from app.jobs.runner import CHECK_AGAIN_HINT

log = logging.getLogger("vibescan.email")

KIND = "email"
SOURCE_TOOL = "email"
BANDS = {"parse": (0, 10), "dns": (10, 85), "evaluate": (85, 92), "summary": (92, 99)}
LIVE_OFF_TEXT = "Live DNS lookups are turned off"
LIVE_OFF_HINT = "Turn on Allow live DNS lookups in Settings, or paste the records instead"
LIVE_RECORDS_IGNORED = (
    "Live mode reads only message headers from the pasted text; the records in it were ignored"
)
CANCELLED_TEXT = "Cancelled by user"
SHUTDOWN_TEXT = "The server stopped while this check was running."
CHECK_EVERY = 50  # records / drafts between cancel checks

# The pasted-records event, in record order; MTA-STS covers its TXT record and its policy file.
_READ_ORDER: tuple[tuple[str, tuple[RecordType, ...]], ...] = (
    ("SPF", ("spf",)),
    ("DMARC", ("dmarc",)),
    ("DKIM", ("dkim",)),
    ("MX", ("mx",)),
    ("MTA-STS", ("mta_sts", "mta_sts_policy")),
    ("TLS-RPT", ("tls_rpt",)),
    ("BIMI", ("bimi",)),
)

Check = Callable[[], None]


class _Failed(Exception):
    """The check cannot run (live lookups off, no resolver): the row ends `failed`."""

    def __init__(self, message: str, hint: str) -> None:
        super().__init__(message)
        self.message = message
        self.hint = hint


@dataclasses.dataclass
class _Live:
    result: live.LiveResult
    resolvers: list[live.Resolver]


# --- messages ------------------------------------------------------------------------------------


def done_message(n_domains: int, counts: Mapping[str, int]) -> str:
    """`"Checked 1 domain: no issues"`, `"Checked 2 domains: 1 critical, 2 high"`."""
    noun = "domain" if n_domains == 1 else "domains"
    parts = [f"{counts[sev]} {sev}" for sev in SEVERITY_ORDER if counts.get(sev, 0) > 0]
    return f"Checked {n_domains} {noun}: {', '.join(parts) if parts else 'no issues'}"


def _and_list(parts: Sequence[str]) -> str:
    if len(parts) <= 1:
        return "".join(parts)
    return f"{', '.join(parts[:-1])} and {parts[-1]}"


def _read_events(result: PasteResult, domain: str) -> tuple[str, str | None]:
    """The two plain events of pasted mode for one domain: what was read, what was not."""
    pasted = dataclasses.replace(
        result,
        records=tuple(
            r for r in result.records if r.source != "declared_absent" and r.state != "missing"
        ),
    )
    read = found_types(pasted, domain)
    accounted = found_types(result, domain)
    suffix = "._domainkey." + domain
    selectors = {
        r.selector or r.name
        for r in pasted.records
        if r.type == "dkim" and (r.name == UNNAMED or r.name.endswith(suffix))
    }
    found: list[str] = []
    missing: list[str] = []
    for label, types in _READ_ORDER:
        if any(t in read for t in types):
            if label == "DKIM":
                n = max(1, len(selectors))
                label = f"{n} DKIM selector" if n == 1 else f"{n} DKIM selectors"
            found.append(label)
        elif not any(t in accounted for t in types):
            missing.append(label)
    what = _and_list(found) if found else "no records"
    first = f"Reading the pasted records: found {what} for {domain}"
    return first, (f"Not pasted: {', '.join(missing)}" if missing else None)


# --- database steps (each runs in a worker thread) ---------------------------------------------


def _start(sf: sessionmaker[Session], key: str) -> bool:
    """R86: only a still-queued row starts; a cancelled or deleted one is left alone."""
    with sf() as s:
        # UPDATE scans SET status='running', phase='parse', started_at=now
        #   WHERE id=:key AND status='queued'
        started = s.execute(
            update(Scan)
            .where(Scan.id == key, Scan.status == "queued")
            .values(status="running", phase="parse", started_at=utcnow())
            .execution_options(synchronize_session=False)
        )
        s.commit()
        return bool(started.rowcount)


def _set_phase(sf: sessionmaker[Session], key: str, phase: str) -> None:
    """Move a running row to `phase` (spec §9.2, Plan decision 17).

    `ScanEvents.progress` writes the phase only when the percentage grows, so a band that already
    reached the next band's start would leave the old phase showing; the phase is set on its own.
    """
    with sf() as s:
        # UPDATE scans SET phase=:phase WHERE id=:key AND status='running'
        s.execute(
            update(Scan)
            .where(Scan.id == key, Scan.status == "running")
            .values(phase=phase)
            .execution_options(synchronize_session=False)
        )
        s.commit()


def _target(sf: sessionmaker[Session], key: str) -> dict[str, Any] | None:
    with sf() as s:
        scan = s.get(Scan, key)
        if scan is None:
            return None
        try:
            value = json.loads(scan.target_json or "{}")
        except ValueError:
            value = {}
        return value if isinstance(value, dict) else {}


def _end(
    sf: sessionmaker[Session],
    key: str,
    status: str,
    *,
    message: str,
    level: str,
    error: str | None = None,
) -> None:
    """One transaction: no findings kept, the row finished, one plain event (if it still runs)."""
    with sf() as s:
        scan = s.get(Scan, key)
        if scan is None:
            return
        s.execute(delete(Finding).where(Finding.scan_id == key))
        ended = s.execute(
            update(Scan)
            .where(Scan.id == key, Scan.status == "running")
            .values(status=status, error_text=error, finished_at=utcnow())
            .execution_options(synchronize_session=False)
        )
        if ended.rowcount:
            s.add(ScanEvent(scan_id=key, phase=scan.phase, level=level, message=message))
        s.commit()


def _providers(sf: sessionmaker[Session], source_scan_id: object, domains: Sequence[str]) -> list:
    """Sending-provider hints the code scan the domains came from harvested (spec §6.3 step 3)."""
    if not isinstance(source_scan_id, str):
        return []
    with sf() as s:
        scan = s.get(Scan, source_scan_id)
        if scan is None or scan.kind != "code":
            return []
        try:
            summary = json.loads(scan.summary_json or "{}")
        except ValueError:
            return []
    rows = summary.get("email_domains") if isinstance(summary, dict) else None
    out: list[str] = []
    for row in rows if isinstance(rows, list) else []:
        if not isinstance(row, dict) or row.get("domain") not in domains:
            continue
        hints = row.get("providers")
        for name in hints if isinstance(hints, list) else []:
            if isinstance(name, str) and name not in out:
                out.append(name)
    return out


def _subject_domain(row: Finding) -> str | None:
    try:
        evidence = json.loads(row.evidence_json or "{}")
    except ValueError:
        return None
    domain = evidence.get("domain") if isinstance(evidence, dict) else None
    return domain if isinstance(domain, str) else None


def _previous_scan_id(s: Session, scan: Scan, domain: str) -> str | None:
    named = func.json_each(Scan.target_json, "$.domains").table_valued("value")
    return s.scalars(
        select(Scan.id)
        .where(
            Scan.kind == KIND,
            Scan.status == "done",
            Scan.id != scan.id,
            Scan.created_at <= scan.created_at,
            exists(select(literal(1)).select_from(named).where(named.c.value == domain)),
        )
        .order_by(Scan.finished_at.desc().nulls_last(), Scan.created_at.desc(), Scan.id.desc())
        .limit(1)
    ).first()


def carry_triage(sf: sessionmaker[Session], scan_id: str, domains: Sequence[str]) -> int:
    """Copy triage onto this scan's email rows from the last done check of each domain.

    For each domain: the latest other `email` scan that is `done`, names the domain in
    `target_json.domains` and is not newer than this one; `match_previous` pairs its email rows
    of that domain with this scan's; a match whose old status is in `CARRY_STATUSES` copies
    `status` and `status_changed_at` (R46). Only `email` rows of email scans are read or
    written. Returns how many rows were changed.
    """
    with sf() as s:
        scan = s.get(Scan, scan_id)
        if scan is None:
            return 0
        new_rows = list(
            s.scalars(
                select(Finding).where(
                    Finding.scan_id == scan_id, Finding.source_tool == SOURCE_TOOL
                )
            )
        )
        carried = 0
        for domain in dict.fromkeys(domains):
            previous = _previous_scan_id(s, scan, domain)
            if previous is None:
                continue
            old_rows = [
                r
                for r in s.scalars(
                    select(Finding).where(
                        Finding.scan_id == previous, Finding.source_tool == SOURCE_TOOL
                    )
                )
                if _subject_domain(r) == domain
            ]
            mine = [r for r in new_rows if _subject_domain(r) == domain]
            old_by_id = {r.id: r for r in old_rows}
            for new_id, old_id in match_previous(old_rows, mine).items():
                old = old_by_id[old_id]
                if old.status not in CARRY_STATUSES:
                    continue
                row = next(r for r in mine if r.id == new_id)
                row.status = old.status
                row.status_changed_at = old.status_changed_at
                carried += 1
        s.commit()
        return carried


def _summarise(
    sf: sessionmaker[Session],
    key: str,
    mode: str,
    results: Sequence[DomainResult],
    found: _Live | None,
    check: Check,
) -> dict[str, Any] | None:
    """Build the summary from the stored rows and write it in one commit; None: row gone."""
    dns_problem = found is not None and (found.result.stopped is not None or found.result.capped)
    coverage, reasons = coverage_for(results, dns_problem=dns_problem)
    with sf() as s:
        scan = s.get(Scan, key)
        if scan is None:
            return None
        rows = list(s.scalars(select(Finding).where(Finding.scan_id == key)))
        summary = compute_summary(rows, coverage, {"scanner_errors": [], "scanner": {}})
        summary["coverage_reasons"] = reasons
        if any_evaluated(results):  # R102: partial coverage changes the copy, never the grade
            summary["incomplete"] = False
            summary["grade"] = grade_for(summary["risk"])
        else:
            summary["incomplete"] = True
            summary["grade"] = None
        finding_ids: dict[tuple[str, str], int] = {}
        for row in rows:
            try:
                evidence = json.loads(row.evidence_json or "{}")
            except ValueError:
                continue
            subject = evidence.get("subject") if isinstance(evidence, dict) else None
            if isinstance(subject, str):
                finding_ids.setdefault((row.rule_id, subject), row.id)
        dns = None if found is None else found.result.dns_block(found.resolvers)
        summary["email"] = email_block(mode, results, finding_ids, dns)
        check()
        scan.summary_json = json.dumps(summary)
        s.commit()
    return summary


# --- phases --------------------------------------------------------------------------------------


def _pasted_phase(
    events: ScanEvents, target: Mapping[str, Any], domains: list[str], check: Check
) -> tuple[Observations, HeaderFacts | None]:
    declared = target.get("declared_absent")
    result = parse_paste(
        str(target.get("pasted") or ""),
        domains,
        declared_absent=declared if isinstance(declared, dict) else None,
    )
    check()
    for domain in domains:
        first, second = _read_events(result, domain)
        events.log("parse", first)
        if second is not None:
            events.log("parse", second)
    events.progress(BANDS["parse"][1], force=True)
    return Observations(result.records), result.headers


def _live_setup(
    sf: sessionmaker[Session],
    ctx: JobContext,
    events: ScanEvents,
    target: Mapping[str, Any],
    domains: list[str],
) -> tuple[list[live.Resolver], HeaderFacts | None, dict[str, list[str]]]:
    if ctx.settings.network_off:  # R106: the hard off wins over allow_dns_live
        raise _Failed(*LIVE_HARD_OFF)
    if not netpolicy.dns_live_allowed(read_settings(sf)):
        raise _Failed(LIVE_OFF_TEXT, LIVE_OFF_HINT)
    try:
        resolvers = live.discover_resolvers(ctx.settings)
    except live.NoResolver:
        raise _Failed(live.NO_RESOLVER_TEXT, live.NO_RESOLVER_HINT) from None
    pasted = str(target.get("pasted") or "")
    headers: HeaderFacts | None = None
    selectors: dict[str, list[str]] = {}
    if pasted.strip():
        facts = parse_headers(pasted)
        if facts.from_domain or facts.return_path_domain or facts.dkim or facts.results:
            headers = facts
        selectors = {d: header_selectors(facts, d) for d in domains}
        records = [r for r in parse_paste(pasted, domains).records if r.source != "declared_absent"]
        if records:
            events.log("parse", LIVE_RECORDS_IGNORED, level="warn")
    events.progress(BANDS["parse"][1], force=True)
    return resolvers, headers, selectors


async def _live_phase(
    key: str,
    ctx: JobContext,
    events: ScanEvents,
    target: Mapping[str, Any],
    domains: list[str],
) -> tuple[_Live, HeaderFacts | None]:
    sf = ctx.session_factory
    resolvers, headers, from_headers = await asyncio.to_thread(
        _live_setup, sf, ctx, events, target, domains
    )
    providers = await asyncio.to_thread(_providers, sf, target.get("source_scan_id"), domains)
    labels = ", ".join(r.label for r in resolvers)
    lo, hi = BANDS["dns"]
    for domain in domains:
        await asyncio.to_thread(
            events.log, "dns", f"Looking up DNS records for {domain} via {labels}", pct=lo
        )
    band = events.band(lo, hi)

    def progress(done: int, total: int) -> None:  # run_live calls it in a worker thread
        band.at(done / total if total else 1.0)

    raw = target.get("selectors")
    requested = [s for s in raw if isinstance(s, str)] if isinstance(raw, list) else []
    result = await live.run_live(
        domains,
        resolvers=resolvers,
        events=events,
        scan_id=key,
        cancel=ctx.cancel,
        opt_in=live.OptIn(sf),
        selectors=dict.fromkeys(domains, requested),
        header_selectors=from_headers,
        providers=providers,
        progress=progress,
    )
    await asyncio.to_thread(events.diagnostic, "dns", result.diagnostic(resolvers))
    return _Live(result, resolvers), headers


def _evaluate_phase(
    sf: sessionmaker[Session],
    key: str,
    events: ScanEvents,
    obs: Observations,
    domains: list[str],
    mode: str,
    headers: HeaderFacts | None,
    found: _Live | None,
    check: Check,
) -> list[DomainResult]:
    check()
    events.progress(BANDS["evaluate"][0], phase="evaluate", force=True)
    results: list[DomainResult] = []
    drafts: list[FindingDraft] = []
    seen = 0
    for domain in domains:
        check()
        kwargs: dict[str, Any] = {}
        if found is not None:
            kwargs["selectors_tried"] = found.result.selectors_tried.get(domain, 0)
            kwargs["wildcard"] = found.result.wildcard.get(domain, False)
        result = evaluate_domain(domain, obs, mode=mode, headers=headers, **kwargs)
        results.append(result)
        for line in result.errors:
            events.log("evaluate", line, level="warn")
        for draft in drafts_for(result, obs):
            seen += 1
            if seen % CHECK_EVERY == 0:
                check()
            drafts.append(draft)
    stored = persist_subject_drafts(sf, key, drafts, check=check)
    events.findings(stored.inserted)
    check()
    carry_triage(sf, key, domains)
    events.progress(BANDS["evaluate"][1], force=True)
    return results


async def _run(key: str, ctx: JobContext, events: ScanEvents, check: Check) -> None:
    sf = ctx.session_factory
    target = await asyncio.to_thread(_target, sf, key)
    if target is None:
        return  # deleted between the start and now
    raw = target.get("domains")
    domains = [d for d in raw if isinstance(d, str)] if isinstance(raw, list) else []
    mode = "live" if target.get("mode") == "live" else "pasted"
    check()
    found: _Live | None = None
    if mode == "live":
        found, headers = await _live_phase(key, ctx, events, target, domains)
        obs = Observations(found.result.records)
    else:
        obs, headers = await asyncio.to_thread(_pasted_phase, events, target, domains, check)
    check()
    await asyncio.to_thread(_set_phase, sf, key, "evaluate")
    results = await asyncio.to_thread(
        _evaluate_phase, sf, key, events, obs, domains, mode, headers, found, check
    )
    check()
    await asyncio.to_thread(_set_phase, sf, key, "summary")
    await asyncio.to_thread(events.progress, BANDS["summary"][0], phase="summary", force=True)
    summary = await asyncio.to_thread(_summarise, sf, key, mode, results, found, check)
    if summary is None:
        return
    await asyncio.to_thread(events.done, done_message(len(domains), summary["by_severity"]))


async def run_email_scan(key: str, ctx: JobContext) -> None:
    """The `email_scan` job (spec §9): see the module docstring."""
    sf = ctx.session_factory
    if not await asyncio.to_thread(_start, sf, key):
        return  # cancelled while queued, or deleted (R86)
    events = ScanEvents(sf, key)

    def check() -> None:
        if ctx.cancel.is_set():
            raise ScanCancelled()

    try:
        await _run(key, ctx, events, check)
    except ScanCancelled:
        if ctx.cancel.reason == SHUTDOWN:  # the server is stopping: the user did not cancel
            await asyncio.to_thread(
                _end,
                sf,
                key,
                "failed",
                message=f"{SHUTDOWN_TEXT} {CHECK_AGAIN_HINT}",
                level="error",
                error=SHUTDOWN_TEXT,
            )
        else:
            await asyncio.to_thread(
                _end, sf, key, "cancelled", message=CANCELLED_TEXT, level="warn"
            )
    except _Failed as exc:
        await asyncio.to_thread(
            _end,
            sf,
            key,
            "failed",
            message=f"{exc.message}. {exc.hint}",
            level="error",
            error=exc.message,
        )
