"""Per-domain evaluation, coverage and the `summary.email` block (spec §9.3, §5.9).

Pure: `evaluate_domain` runs every check module over one `Observations` table (pasted or
live, the same code either way) and returns the record views the results cards show, the
issues, what was not checked and why coverage is partial. Each record type's check runs on its
own: a bug in one makes that record `unverified` (never a silent pass) and the others still
run. The check functions are module attributes here so a test can replace one.
"""

import logging
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass, field
from typing import Literal

from app.email.bimi import bimi_issues
from app.email.dkim import UNNAMED, dkim_issues, parse_dkim
from app.email.dmarc import DmarcPolicy, dmarc_issues, looks_like_dmarc
from app.email.explain import MAX_RECORD_TERMS, Term, explain_record
from app.email.headers import HeaderFacts, header_issues, header_selectors
from app.email.model import (
    CORE_RECORDS,
    PARAM_MAX,
    RAW_SUMMARY_MAX,
    Issue,
    Observations,
    RecordObs,
    RecordState,
    RecordType,
    Source,
    clean_text,
)
from app.email.mtasts import mta_sts_issues
from app.email.mx import has_mx, mx_issues
from app.email.names import owner_name, registrable
from app.email.rules import RULE_PREFIX, subject_of, to_draft
from app.email.spf import SpfWalk, is_spf, spf_issues, spf_walk
from app.email.tlsrpt import tls_rpt_issues
from app.findings.schema import FindingDraft

log = logging.getLogger(__name__)

Mode = Literal["pasted", "live"]

PUBLIC_TYPES: tuple[RecordType, ...] = (
    "spf",
    "dmarc",
    "dkim",
    "mx",
    "mta_sts",
    "tls_rpt",
    "bimi",
)
TYPE_LABELS: dict[str, str] = {
    "spf": "SPF",
    "dmarc": "DMARC",
    "dkim": "DKIM",
    "mx": "MX",
    "mta_sts": "MTA-STS",
    "tls_rpt": "TLS-RPT",
    "bimi": "BIMI",
}
CATEGORY = "email_auth"
MAX_DOMAINS = 5
MAX_RECORD_VIEWS = 30
MAX_MESSAGE_RESULTS = 20
NOTE_MAX = 300

WILDCARD_NOTE = "This domain answers every name; selectors were not guessed"
CRASH_NOTE = "Could not be evaluated (internal error)"
_DNS_FAILED: frozenset[str] = frozenset(("lookup_failed", "refused"))
_NOT_READ: frozenset[str] = frozenset(("not_provided", "truncated", "unverified"))


@dataclass(frozen=True)
class RecordView:
    """One record as the results card shows it; `issue_keys` are `(rule_id, subject)`."""

    type: RecordType
    name: str
    state: RecordState
    source: Source
    raw: str
    selector: str | None
    note: str | None
    facts: Mapping[str, object]
    terms: tuple[Term, ...]
    issue_keys: tuple[tuple[str, str], ...]


@dataclass(frozen=True)
class DomainResult:
    domain: str
    org_domain: str
    issues: tuple[Issue, ...]
    records: tuple[RecordView, ...]
    not_checked: tuple[RecordType, ...]
    reason: str | None
    selectors_tried: int
    selectors_note: str | None
    message: Mapping[str, object] | None
    errors: tuple[str, ...]


@dataclass
class _View:
    """A record view being built; `value` is the text its terms explain."""

    type: RecordType
    name: str
    state: RecordState
    source: Source
    raw: str
    values: tuple[str, ...] = ()
    selector: str | None = None
    note: str | None = None
    facts: dict[str, object] = field(default_factory=dict)
    terms: tuple[Term, ...] = ()
    issues: list[Issue] = field(default_factory=list)
    query: Mapping[str, object] | None = None


def _view(rec: RecordObs) -> _View:
    return _View(
        type=rec.type,
        name=rec.name,
        state=rec.state,
        source=rec.source,
        raw="\n".join(rec.values),
        values=rec.values,
        selector=rec.selector,
        note=rec.note,
        query=rec.query,
    )


def _views(*recs: RecordObs | None) -> list[_View]:
    return [_view(rec) for rec in recs if rec is not None]


def _matches(view: _View, issue: Issue) -> bool:
    if issue.record != view.type or issue.name != view.name:
        return False
    return view.type != "dkim" or issue.selector == view.selector


def _attach(views: Sequence[_View], issues: Sequence[Issue]) -> None:
    for view in views:
        view.issues = [i for i in issues if _matches(view, i)]


def _first(values: Sequence[str], test: Callable[[str], bool]) -> str | None:
    return next((v for v in values if test(v)), None)


@dataclass
class _State:
    """What later checks need from earlier ones."""

    walk: SpfWalk | None = None
    policy: DmarcPolicy | None = None
    dmarc_missing: bool = False
    has_mx: bool | None = None
    has_mta_sts: bool = False
    extra_states: list[str] = field(default_factory=list)


def _spf(domain: str, obs: Observations, live: bool, st: _State, views: list[_View]) -> list[Issue]:
    issues = spf_issues(domain, obs, live=live)
    walk = spf_walk(domain, obs)
    st.walk = walk
    if walk is not None:
        for target, _ in walk.unverified:
            rec = obs.get("spf", target)
            if rec is not None:
                st.extra_states.append(rec.state)
    _attach(views, issues)
    for view in views:
        if view.state != "found":
            continue
        if walk is not None:
            all_text = None if walk.effective_all is None else f"{walk.effective_all}all"
            view.facts = {"lookups": walk.lookups, "lookups_exact": walk.exact, "all": all_text}
        value = _first(view.values, is_spf)
        if value is not None:
            view.terms = explain_record("spf", value, view.issues, walk=walk)
    return issues


def _dmarc(
    domain: str, obs: Observations, live: bool, st: _State, views: list[_View]
) -> list[Issue]:
    issues, policy = dmarc_issues(domain, obs, live=live)
    st.policy = policy
    st.dmarc_missing = any(i.rule == "dmarc.missing" for i in issues)
    _attach(views, issues)
    org = registrable(domain)
    for view in views:
        if policy is not None:
            view.facts = {
                "policy": policy.effective,
                "pct": policy.pct,
                "inherited_from": policy.inherited_from,
            }
        own = _first(view.values, looks_like_dmarc) if view.state == "found" else None
        if own is not None:
            view.terms = explain_record("dmarc", own, view.issues)
            continue
        if view.state not in ("found", "missing") or org == domain:
            continue
        parent = obs.get("dmarc", owner_name(org, "dmarc"))
        if parent is not None:
            st.extra_states.append(parent.state)
        if policy is not None and policy.inherited_from is not None and parent is not None:
            value = _first(parent.values, looks_like_dmarc) or ""
            view.raw = value
            view.note = f"No record of its own; the policy of {org} applies (parent domain guessed)"
            view.terms = explain_record("dmarc", value, view.issues)
        elif parent is None or parent.state not in ("found", "missing"):
            view.state = "unverified"
            view.note = (
                f"No record of its own; {org} (the parent domain, guessed) was not checked, so "
                "the policy that applies is not known"
            )
    return issues


def _owned_dkim(rec: RecordObs, base: str) -> bool:
    if rec.type != "dkim":
        return False
    if rec.selector is None:
        return rec.name == UNNAMED
    return rec.name.lower().removesuffix(".") == f"{rec.selector}._domainkey.{base}"


def _key_value(values: Sequence[str]) -> str | None:
    """The value a DKIM check reads: the first with a `p=` tag, else the first."""
    for value in values:
        if any(p.strip().lower().startswith("p=") for p in value.split(";")):
            return value
    return values[0] if values else None


def _dkim(
    domain: str,
    obs: Observations,
    live: bool,
    selectors_tried: int,
    views: list[_View],
) -> list[Issue]:
    issues = dkim_issues(domain, obs, live=live, selectors_tried=selectors_tried)
    none_found = next((i for i in issues if i.rule == "dkim.none_found"), None)
    if none_found is not None:
        views.append(
            _View(
                type="dkim",
                name=none_found.name,
                state="missing",
                source=none_found.source,
                raw="",
                note=f"No DKIM key at the {selectors_tried} selectors tried",
            )
        )
    _attach(views, issues)
    for view in views:
        if view.state != "found":
            continue
        value = _key_value(view.values)
        if value is None:
            continue
        key = parse_dkim(value)
        view.facts = {"key_type": key.key_type, "bits": key.bits}
        view.terms = explain_record("dkim", value, view.issues)
    return issues


_READ_WHOLE: frozenset[str] = frozenset(("mx", "mta_sts_policy"))


def _simple(views: list[_View], issues: list[Issue]) -> list[Issue]:
    """Attach issues and terms: MX entries and a policy file are read whole, the rest by their
    first value (a duplicate is already an issue of its own)."""
    _attach(views, issues)
    for view in views:
        if view.state == "found" and view.values:
            value = view.raw if view.type in _READ_WHOLE else view.values[0]
            view.terms = explain_record(view.type, value, view.issues)
    return issues


def _message(headers: HeaderFacts) -> dict[str, object]:
    results = [{"method": r.method, "result": r.result} for r in headers.results]
    return {"from": headers.from_domain, "results": results[:MAX_MESSAGE_RESULTS]}


def _header_note(domain: str, obs: Observations, headers: HeaderFacts) -> str | None:
    for selector in header_selectors(headers, domain):
        name = owner_name(domain, "dkim", selector=selector)
        rec = obs.get("dkim", name, selector)
        if rec is None or rec.state == "not_provided":
            return f"Selector {selector} signed this message — paste {name} to check its key"
    return None


def _crashed(label: str, domain: str, views: Sequence[_View], errors: list[str]) -> None:
    log.exception("email: evaluating the %s record of %s failed", label, domain)
    for view in views:
        view.state = "unverified"
        view.note = CRASH_NOTE
        view.facts, view.terms, view.issues = {}, (), []
    errors.append(f"Could not evaluate the {label} record of {domain} (internal error)")


def _freeze(view: _View) -> RecordView:
    keys: list[tuple[str, str]] = []
    for issue in view.issues:
        key = (RULE_PREFIX + issue.rule, subject_of(issue))
        if key not in keys:
            keys.append(key)
    facts = dict(view.facts)
    ms = None if view.query is None else view.query.get("ms")
    if isinstance(ms, int):  # a live lookup: the card shows how long it took
        facts["ms"] = ms
    return RecordView(
        type=view.type,
        name=view.name,
        state=view.state,
        source=view.source,
        raw=clean_text(view.raw, RAW_SUMMARY_MAX),
        selector=view.selector,
        note=None if view.note is None else clean_text(view.note, NOTE_MAX),
        facts=facts,
        terms=view.terms[:MAX_RECORD_TERMS],
        issue_keys=tuple(keys),
    )


def _reason(views: Sequence[_View], st: _State, errors: Sequence[str], *, live: bool) -> str | None:
    states = [v.state for v in views] + st.extra_states
    if any(s in _DNS_FAILED for s in states):
        return "dns_incomplete"
    unverified_include = st.walk is not None and bool(st.walk.unverified)
    if live:
        unread = any(v.state in _NOT_READ for v in views)
        return "dns_incomplete" if unread or unverified_include or errors else None
    for rtype in CORE_RECORDS:
        typed = [v for v in views if v.type == rtype]
        if not typed or any(v.state in _NOT_READ for v in typed):
            return "records_not_provided"
    return "records_not_provided" if unverified_include or errors else None


def evaluate_domain(
    domain: str,
    obs: Observations,
    *,
    mode: Mode,
    headers: HeaderFacts | None = None,
    selectors_tried: int = 0,
    wildcard: bool = False,
) -> DomainResult:
    """Evaluate every record of `domain` in `obs` (spec §5, §9.3)."""
    live = mode == "live"
    base = domain.lower().removesuffix(".")
    st = _State()
    errors: list[str] = []
    issues: list[Issue] = []
    all_views: list[_View] = []

    def step(label: str, views: list[_View], run: Callable[[], list[Issue]]) -> None:
        try:
            found = run()
        except Exception:
            _crashed(label, domain, views, errors)
        else:
            issues.extend(found)
        all_views.extend(views)

    spf_views = _views(obs.get("spf", domain))
    step("SPF", spf_views, lambda: _spf(domain, obs, live, st, spf_views))

    dmarc_views = _views(obs.get("dmarc", owner_name(domain, "dmarc")))
    step("DMARC", dmarc_views, lambda: _dmarc(domain, obs, live, st, dmarc_views))

    dkim_views = [
        _view(rec)
        for rec in obs.all()
        if _owned_dkim(rec, base) and not (live and rec.state == "missing")
    ]
    step("DKIM", dkim_views, lambda: _dkim(domain, obs, live, selectors_tried, dkim_views))

    mx_views = _views(obs.get("mx", domain))

    def run_mx() -> list[Issue]:
        found = mx_issues(domain, obs)
        st.has_mx = has_mx(obs, domain)
        return _simple(mx_views, found)

    step("MX", mx_views, run_mx)

    sts_txt = obs.get("mta_sts", owner_name(domain, "mta_sts"))
    sts_views = _views(sts_txt, obs.get("mta_sts_policy", f"mta-sts.{domain}"))
    st.has_mta_sts = sts_txt is not None and sts_txt.state == "found"
    step(
        "MTA-STS",
        sts_views,
        lambda: _simple(sts_views, mta_sts_issues(domain, obs, has_mx=st.has_mx)),
    )

    tls_views = _views(obs.get("tls_rpt", owner_name(domain, "tls_rpt")))
    step(
        "TLS-RPT",
        tls_views,
        lambda: _simple(tls_views, tls_rpt_issues(domain, obs, has_mta_sts=st.has_mta_sts)),
    )

    suffix = "._bimi." + base
    bimi_views = [_view(rec) for rec in obs.of_type("bimi", domain) if rec.name.endswith(suffix)]

    def run_bimi() -> list[Issue]:
        enforced = st.policy.enforced if st.policy is not None else None
        if enforced is None and st.dmarc_missing:
            enforced = False
        return _simple(bimi_views, bimi_issues(domain, obs, dmarc_enforced=enforced))

    step("BIMI", bimi_views, run_bimi)

    message: dict[str, object] | None = None
    note = WILDCARD_NOTE if wildcard else None
    if headers is not None:
        try:
            issues.extend(header_issues(domain, headers))
            message = _message(headers)
            if note is None and not live:
                note = _header_note(domain, obs, headers)
        except Exception:
            log.exception("email: evaluating the message headers for %s failed", domain)
            errors.append(f"Could not evaluate the message headers of {domain} (internal error)")

    checked = {v.type for v in all_views if v.state != "not_provided"}
    return DomainResult(
        domain=domain,
        org_domain=registrable(domain),
        issues=tuple(issues),
        records=tuple(_freeze(v) for v in all_views),
        not_checked=tuple(t for t in PUBLIC_TYPES if t not in checked),
        reason=_reason(all_views, st, errors, live=live),
        selectors_tried=selectors_tried,
        selectors_note=note,
        message=message,
        errors=tuple(errors),
    )


# --- across domains ----------------------------------------------------------------------------


def drafts_for(result: DomainResult, obs: Observations) -> list[FindingDraft]:
    """The finding drafts of one domain, one per `(rule, subject)` (the first wins)."""
    seen: set[tuple[str, str]] = set()
    out: list[FindingDraft] = []
    for issue in result.issues:
        key = (issue.rule, subject_of(issue))
        if key in seen:
            continue
        seen.add(key)
        rec = obs.get(issue.record, issue.name, issue.selector)
        out.append(to_draft(issue, query=rec.query if rec is not None else None))
    return out


def coverage_for(
    results: Sequence[DomainResult], *, dns_problem: bool
) -> tuple[dict[str, str], dict[str, str]]:
    """`({"email_auth": "ran"|"partial"}, reasons)`; `dns_incomplete` wins (Plan decision 13)."""
    reasons = {r.reason for r in results if r.reason is not None}
    if dns_problem or "dns_incomplete" in reasons:
        return {CATEGORY: "partial"}, {CATEGORY: "dns_incomplete"}
    if reasons:
        return {CATEGORY: "partial"}, {CATEGORY: "records_not_provided"}
    return {CATEGORY: "ran"}, {}


def any_evaluated(results: Sequence[DomainResult]) -> bool:
    """True when some record of some domain was read (`found`) or shown absent (`missing`)."""
    return any(v.state in ("found", "missing") for r in results for v in r.records)


def _clean(value: object) -> object:
    return clean_text(value, PARAM_MAX) if isinstance(value, str) else value


def _record_block(
    view: RecordView, finding_ids: Mapping[tuple[str, str], int]
) -> dict[str, object]:
    ids: list[int] = []
    for key in view.issue_keys:
        fid = finding_ids.get(key)
        if fid is not None and fid not in ids:
            ids.append(fid)
    return {
        "type": view.type,
        "name": clean_text(view.name, PARAM_MAX * 3),
        "state": view.state,
        "source": view.source,
        "selector": None if view.selector is None else clean_text(view.selector, PARAM_MAX),
        "note": None if view.note is None else clean_text(view.note, NOTE_MAX),
        "raw": clean_text(view.raw, RAW_SUMMARY_MAX),
        "facts": {k: _clean(v) for k, v in view.facts.items()},
        "terms": [
            {"text": t.text, "meaning": t.meaning, "lookups": t.lookups, "rule": t.rule}
            for t in view.terms[:MAX_RECORD_TERMS]
        ],
        "finding_ids": ids,
    }


def _message_block(message: Mapping[str, object] | None) -> dict[str, object] | None:
    if message is None:
        return None
    results = message.get("results")
    rows = results if isinstance(results, list) else []
    return {
        "from": _clean(message.get("from")),
        "results": [
            {"method": _clean(row.get("method")), "result": _clean(row.get("result"))}
            for row in rows[:MAX_MESSAGE_RESULTS]
            if isinstance(row, Mapping)
        ],
    }


def email_block(
    mode: str,
    results: Sequence[DomainResult],
    finding_ids: Mapping[tuple[str, str], int],
    dns: Mapping[str, object] | None,
) -> dict:
    """The `summary["email"]` block (spec §9.3), capped and cleaned."""
    domains = [
        {
            "domain": clean_text(r.domain, PARAM_MAX * 3),
            "org_domain": clean_text(r.org_domain, PARAM_MAX * 3),
            "records": [_record_block(v, finding_ids) for v in r.records[:MAX_RECORD_VIEWS]],
            "not_checked": list(r.not_checked),
            "selectors_tried": r.selectors_tried,
            "selectors_note": None
            if r.selectors_note is None
            else clean_text(r.selectors_note, NOTE_MAX),
            "message": _message_block(r.message),
        }
        for r in results[:MAX_DOMAINS]
    ]
    return {"mode": mode, "domains": domains, "dns": None if dns is None else dict(dns)}
