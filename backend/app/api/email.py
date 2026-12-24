"""Email API (spec §10.2): live-lookup status, a paste preview, and the latest check per domain.

None of these routes opens a connection: `/status` reads this PC's resolver configuration (cached
for `RESOLVER_CACHE_S`) only while live DNS lookups are allowed, `/preview` parses pasted text
in memory and writes nothing, and `/checks` reads stored scans.
"""

import asyncio
import json
import threading
import time
from collections.abc import Sequence
from typing import Annotated, Any

from fastapi import APIRouter, Query
from sqlalchemy import case, exists, func, select
from sqlalchemy.orm import Session, sessionmaker

from app import netpolicy
from app.api.deps import SessionFactoryDep, SettingsDep
from app.config import Settings
from app.db.models import Scan
from app.db.settings_store import read_settings
from app.email.api_models import (
    EmailCheckOut,
    EmailChecksOut,
    EmailLimitsOut,
    EmailPreviewIn,
    EmailPreviewOut,
    EmailStatusOut,
    PreviewDomainOut,
    PreviewRecordOut,
)
from app.email.dkim import UNNAMED
from app.email.headers import header_selectors
from app.email.kind import PASTE_TOO_LARGE, VALIDATION_MESSAGE, normalise_domains
from app.email.live import NO_RESOLVER_TEXT, NoResolver, discover_resolvers
from app.email.model import MAX_PASTE_CHARS, RecordObs, RecordType, clean_text
from app.email.names import NameRefused, is_under, normalise_domain
from app.email.paste import PasteResult, parse_paste
from app.email.spf import include_targets, is_spf, parse_spf
from app.errors import ApiError
from app.findings.scoring import SEVERITY_ORDER

router = APIRouter(prefix="/api/email", tags=["email"])

RESOLVER_CACHE_S = 30.0
RAW_PREVIEW_MAX = 160
MAX_CHECK_DOMAINS = 10
CHECKS_HINT = f"query.domain: give 1 to {MAX_CHECK_DOMAINS} domains"
PREVIEW_TYPES: tuple[RecordType, ...] = ("spf", "dmarc", "dkim", "mx", "mta_sts", "tls_rpt", "bimi")
EMAIL_KIND = "email"
DEFAULT_MODE = "pasted"

# --- /status -------------------------------------------------------------------------------------

type _Found = tuple[list[str], str | None]

_cache_lock = threading.Lock()
_cache: tuple[float, str | None, _Found] | None = None  # (read at, test resolver, result)


def reset_resolver_cache() -> None:
    """Forget the cached resolvers (tests)."""
    global _cache
    with _cache_lock:
        _cache = None


def _resolvers(settings: Settings) -> _Found:
    """The resolver labels (or the no-resolver text), read again at most every 30 seconds."""
    global _cache
    key = settings.dns_resolver_for_tests
    now = time.monotonic()
    with _cache_lock:
        cached = _cache
    if cached is not None and cached[1] == key and now - cached[0] < RESOLVER_CACHE_S:
        return list(cached[2][0]), cached[2][1]
    try:
        found: _Found = ([r.label for r in discover_resolvers(settings)], None)
    except NoResolver:
        found = ([], NO_RESOLVER_TEXT)
    with _cache_lock:
        _cache = (now, key, found)
    return found


def _status(sf: sessionmaker[Session], settings: Settings) -> EmailStatusOut:
    caps = netpolicy.EMAIL_CAPS
    live = not settings.network_off and netpolicy.dns_live_allowed(read_settings(sf))  # R106
    resolvers, error = _resolvers(settings) if live else ([], None)
    return EmailStatusOut(
        live_allowed=live,
        resolvers=resolvers,
        resolver_error=error,
        limits=EmailLimitsOut(
            max_domains=caps.max_domains,
            max_queries=caps.max_queries_per_scan,
            wall_s=caps.wall_s,
            max_paste_chars=MAX_PASTE_CHARS,
        ),
    )


@router.get("/status", response_model=EmailStatusOut)
async def get_status(sf: SessionFactoryDep, settings: SettingsDep) -> EmailStatusOut:
    return await asyncio.to_thread(_status, sf, settings)


# --- /preview ------------------------------------------------------------------------------------


def _owner_domain(rec: RecordObs, domains: Sequence[str]) -> str | None:
    """The scan domain a record is about: the longest one it sits under (or the only one)."""
    if rec.name == UNNAMED:
        return domains[0] if len(domains) == 1 else None
    under = [d for d in domains if is_under(rec.name, d)]
    return max(under, key=len) if under else None


def _spf_targets(records: Sequence[RecordObs]) -> set[str]:
    out: set[str] = set()
    for rec in records:
        if rec.type == "spf" and rec.state == "found":
            for value in rec.values:
                if is_spf(value):
                    out.update(include_targets(parse_spf(value)))
    return out


def _records_of(result: PasteResult, domain: str, domains: Sequence[str]) -> list[RecordObs]:
    """The domain's own records plus the SPF include chain they reach, in result order."""
    owned = {i for i, r in enumerate(result.records) if _owner_domain(r, domains) == domain}
    for _ in range(len(result.records)):  # the include chain, one level per round
        targets = _spf_targets([result.records[i] for i in owned])
        joined = {
            i
            for i, r in enumerate(result.records)
            if i not in owned
            and r.type == "spf"
            and r.name in targets
            and _owner_domain(r, domains) is None
        }
        if not joined:
            break
        owned |= joined
    return [result.records[i] for i in sorted(owned)]


def _record_out(rec: RecordObs) -> PreviewRecordOut:
    return PreviewRecordOut(
        type=rec.type,
        name=clean_text(rec.name, RAW_PREVIEW_MAX),
        state=rec.state,
        source=rec.source,
        selector=None if rec.selector is None else clean_text(rec.selector, RAW_PREVIEW_MAX),
        raw_preview=clean_text(rec.values[0], RAW_PREVIEW_MAX) if rec.values else "",
    )


def _preview(body: EmailPreviewIn) -> EmailPreviewOut:
    if len(body.pasted) > MAX_PASTE_CHARS:
        raise ApiError(422, "paste_too_large", *PASTE_TOO_LARGE)
    domains = normalise_domains(body.domains, live=False)
    result = parse_paste(body.pasted, domains)
    out: list[PreviewDomainOut] = []
    for domain in domains:
        records = _records_of(result, domain, domains)
        own_types = {r.type for r in records if _owner_domain(r, domains) == domain}
        out.append(
            PreviewDomainOut(
                domain=domain,
                records=[_record_out(r) for r in records],
                not_provided=[t for t in PREVIEW_TYPES if t not in own_types],
                selectors_from_headers=(
                    [] if result.headers is None else header_selectors(result.headers, domain)
                ),
            )
        )
    return EmailPreviewOut(
        domains=out,
        unattributed=len(result.unattributed),
        unrecognised_lines=result.unrecognised_lines,
        warnings=list(result.warnings),
    )


@router.post("/preview", response_model=EmailPreviewOut)
async def post_preview(body: EmailPreviewIn) -> EmailPreviewOut:
    return await asyncio.to_thread(_preview, body)


# --- /checks -------------------------------------------------------------------------------------


def _check_domains(raw: Sequence[str] | None) -> list[str]:
    if not raw or len(raw) > MAX_CHECK_DOMAINS:
        raise ApiError(422, "validation_error", VALIDATION_MESSAGE, CHECKS_HINT)
    out: list[str] = []
    for text in raw:
        try:
            name = normalise_domain(text, live=False)
        except NameRefused:
            continue
        if name not in out:
            out.append(name)
    return out


def _json_object(text: str | None) -> dict[str, Any]:
    try:
        value = json.loads(text or "{}")
    except ValueError:
        return {}
    return value if isinstance(value, dict) else {}


def _latest(s: Session, domain: str) -> Scan | None:
    """The newest email scan (any status) whose `target_json` `$.domains` holds `domain`.

    Malformed JSON reads as `{}` and only an array counts, so `json_each` never raises and
    never walks a lone string.
    """
    valid = func.json_valid(Scan.target_json)
    target = case((valid, Scan.target_json), else_="{}")
    array = func.json_type(target, "$.domains") == "array"
    domains = case((array, target), else_='{"domains": []}')
    names = func.json_each(domains, "$.domains").table_valued("value")
    stmt = (
        select(Scan)
        .where(
            Scan.kind == EMAIL_KIND,
            exists(select(1).select_from(names).where(names.c.value == domain)),
        )
        .order_by(Scan.created_at.desc(), Scan.id.desc())
        .limit(1)
    )
    return s.scalars(stmt).first()


def _check_out(domain: str, scan: Scan) -> EmailCheckOut:
    target = _json_object(scan.target_json)
    summary = _json_object(scan.summary_json)
    mode = target.get("mode")
    grade = summary.get("grade")
    coverage = summary.get("coverage")
    email_auth = coverage.get("email_auth") if isinstance(coverage, dict) else None
    by_severity = summary.get("by_severity")
    counts: dict[str, int] = {}
    if isinstance(by_severity, dict):
        for sev in SEVERITY_ORDER:
            value = by_severity.get(sev, 0)
            counts[sev] = value if isinstance(value, int) and not isinstance(value, bool) else 0
    return EmailCheckOut(
        domain=domain,
        scan_id=scan.id,
        status=scan.status,
        mode=mode if isinstance(mode, str) else DEFAULT_MODE,
        finished_at=scan.finished_at,
        grade=grade if isinstance(grade, str) else None,
        coverage=email_auth if isinstance(email_auth, str) else None,
        counts=counts,
    )


def _checks(sf: sessionmaker[Session], domains: Sequence[str]) -> EmailChecksOut:
    items: list[EmailCheckOut] = []
    with sf() as s:
        for domain in domains:
            scan = _latest(s, domain)
            if scan is not None:
                items.append(_check_out(domain, scan))
    return EmailChecksOut(items=items)


@router.get("/checks", response_model=EmailChecksOut)
async def get_checks(
    sf: SessionFactoryDep, domain: Annotated[list[str] | None, Query()] = None
) -> EmailChecksOut:
    domains = _check_domains(domain)
    return await asyncio.to_thread(_checks, sf, domains)
