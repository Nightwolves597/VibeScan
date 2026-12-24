"""SPF (RFC 7208): parse one record, walk its include tree, and list its issues (spec §5.2).

Pure: the walk reads an `Observations` table (pasted or live) and never looks anything up.
Rules the walk follows: include, a, mx, ptr, exists and a followed redirect count one lookup
each across the whole tree; all, ip4, ip6 and exp count none; a redirect ignored because the
record has `all` counts none; a macro domain-spec counts one and is never followed. Expansion
stops once the count reaches the cap plus one (the record already fails) or below the depth
cap, and the count is then a lower bound (`exact=False`).
"""

import ipaddress
import re
from collections.abc import Iterator, Mapping
from dataclasses import dataclass, replace
from typing import Literal

from app import netpolicy
from app.email.model import (
    MAX_TERMS,
    PARAM_MAX,
    SNIPPET_MAX,
    Issue,
    Observations,
    RecordObs,
    clean_text,
)

MAX_SPF_BYTES = 512
LOOKUP_LIMIT = 10  # RFC 7208 §4.6.4
NEAR_LIMIT = 9
VOID_LIMIT = 2
WIDE_IP4_PREFIX = 15
WIDE_IP6_PREFIX = 31
TOO_LONG_NOTE = "longer than 4096 characters"
NOT_PASTED = "not pasted"
HOST_BITS = "host bits set"

_VERSION = re.compile(r"v=spf1(?: |$)", re.IGNORECASE)
_DIRECTIVE = re.compile(r"([+\-?~]?)([A-Za-z][A-Za-z0-9_.-]*)(.*)", re.DOTALL)
_MODIFIER = re.compile(r"([A-Za-z][A-Za-z0-9_.-]*)=(.*)", re.DOTALL)
_A_MX_ARGS = re.compile(r"(?::([^/]+))?(?:/(\d{1,2}))?(?://(\d{1,3}))?")
_DOMAIN_LABEL = re.compile(r"[A-Za-z0-9_-]+")
_LOOKUP_KINDS = frozenset(("include", "a", "mx", "ptr", "exists"))
_DOMAIN_KINDS = frozenset(("include", "a", "mx", "ptr", "exists", "redirect", "exp"))

TermKind = Literal[
    "all",
    "include",
    "a",
    "mx",
    "ptr",
    "ip4",
    "ip6",
    "exists",
    "redirect",
    "exp",
    "modifier",
    "invalid",
]


@dataclass(frozen=True)
class SpfTerm:
    """One term as written; `qualifier` is "" for modifiers and invalid terms."""

    text: str
    kind: TermKind
    qualifier: str
    value: str | None
    prefix: int | None = None
    note: str | None = None


@dataclass(frozen=True)
class SpfRecord:
    raw: str
    terms: tuple[SpfTerm, ...]
    errors: tuple[str, ...]
    all_qualifier: str | None
    redirect: str | None
    lookup_terms: int
    length: int
    macros: tuple[str, ...]
    after_all: tuple[str, ...]


@dataclass(frozen=True)
class SpfWalk:
    lookups: int
    exact: bool
    loops: tuple[str, ...]
    missing: tuple[str, ...]
    unverified: tuple[tuple[str, str], ...]
    void: tuple[str, ...]
    effective_all: str | None
    per_include: Mapping[str, int]
    permerror: bool


def is_spf(value: str) -> bool:
    """`v=spf1` followed by the end of the value or a space, case-insensitive."""
    return _VERSION.match(value) is not None


def _is_macro(spec: str) -> bool:
    return "%{" in spec


def _domain_spec_ok(spec: str) -> bool:
    if _is_macro(spec):
        return all(not c.isspace() for c in spec)
    name = spec[:-1] if spec.endswith(".") else spec
    labels = name.split(".")
    return len(labels) >= 2 and all(_DOMAIN_LABEL.fullmatch(lb) for lb in labels)


def _bad(text: str) -> SpfTerm:
    return SpfTerm(text, "invalid", "", None)


def _ip_term(text: str, qualifier: str, kind: Literal["ip4", "ip6"], arg: str) -> SpfTerm:
    if not arg.startswith(":"):
        return _bad(text)
    spec = arg[1:]
    addr, slash, bits = spec.partition("/")
    limit = 32 if kind == "ip4" else 128
    if slash and (not bits.isdigit() or len(bits) > 3 or int(bits) > limit):
        return _bad(text)
    if "%" in addr:  # a scope id is not an SPF address
        return _bad(text)
    try:
        ip = ipaddress.IPv4Address(addr) if kind == "ip4" else ipaddress.IPv6Address(addr)
    except ValueError:
        return _bad(text)
    prefix = int(bits) if slash else limit
    net = ipaddress.ip_network(f"{ip}/{prefix}", strict=False)
    note = HOST_BITS if net.network_address != ip else None
    return SpfTerm(text, kind, qualifier, spec, prefix, note)


def _directive(text: str) -> SpfTerm:
    m = _DIRECTIVE.fullmatch(text)
    if m is None:
        return _bad(text)
    qualifier = m.group(1) or "+"
    name, arg = m.group(2).lower(), m.group(3)
    if name == "all":
        return SpfTerm(text, "all", qualifier, None) if arg == "" else _bad(text)
    if name in ("include", "exists"):
        spec = arg[1:]
        if not arg.startswith(":") or not _domain_spec_ok(spec):
            return _bad(text)
        return SpfTerm(text, name, qualifier, spec)
    if name in ("a", "mx"):
        args = _A_MX_ARGS.fullmatch(arg)
        if args is None:
            return _bad(text)
        spec, cidr4, cidr6 = args.groups()
        if spec is not None and not _domain_spec_ok(spec):
            return _bad(text)
        if (cidr4 is not None and int(cidr4) > 32) or (cidr6 is not None and int(cidr6) > 128):
            return _bad(text)
        return SpfTerm(text, name, qualifier, spec, int(cidr4) if cidr4 is not None else None)
    if name == "ptr":
        if arg == "":
            return SpfTerm(text, "ptr", qualifier, None)
        spec = arg[1:]
        if not arg.startswith(":") or not _domain_spec_ok(spec):
            return _bad(text)
        return SpfTerm(text, "ptr", qualifier, spec)
    if name in ("ip4", "ip6"):
        return _ip_term(text, qualifier, name, arg)
    return _bad(text)


def _term(text: str) -> SpfTerm:
    if text[:1] not in "+-?~":
        mod = _MODIFIER.fullmatch(text)
        if mod is not None:
            name, value = mod.group(1).lower(), mod.group(2)
            if name in ("redirect", "exp"):
                if not _domain_spec_ok(value):
                    return _bad(text)
                return SpfTerm(text, name, "", value)
            return SpfTerm(text, "modifier", "", value)
    return _directive(text)


def _target(spec: str) -> str:
    name = spec.lower()
    return name[:-1] if name.endswith(".") else name


def parse_spf(value: str) -> SpfRecord:
    """Parse one SPF value; never raises. Bad terms are kept as `kind="invalid"`."""
    length = len(value.encode("utf-8"))
    if not is_spf(value):
        return SpfRecord(value, (), ("not an SPF record",), None, None, 0, length, (), ())
    words = value[len("v=spf1") :].split()
    errors: list[str] = []
    if len(words) > MAX_TERMS:
        errors.append(f"more than {MAX_TERMS} terms")
        words = words[:MAX_TERMS]
    terms = tuple(_term(w) for w in words)
    errors += [t.text for t in terms if t.kind == "invalid"]
    for kind in ("redirect", "exp"):
        if sum(t.kind == kind for t in terms) > 1:
            errors.append(f"{kind}= appears more than once")
    all_index = next((i for i, t in enumerate(terms) if t.kind == "all"), None)
    all_qualifier = None if all_index is None else terms[all_index].qualifier
    redirect = next((t.value for t in terms if t.kind == "redirect"), None)
    after_all: tuple[str, ...] = ()
    if all_index is not None:
        after_all = tuple(
            t.text
            for t in terms[all_index + 1 :]
            if t.kind in _LOOKUP_KINDS | {"ip4", "ip6", "all"}
        )
    record = SpfRecord(
        raw=value,
        terms=terms,
        errors=tuple(errors),
        all_qualifier=all_qualifier,
        redirect=redirect,
        lookup_terms=0,
        length=length,
        macros=tuple(
            t.text
            for t in terms
            if t.kind in _DOMAIN_KINDS - {"exp"} and t.value is not None and _is_macro(t.value)
        ),
        after_all=after_all,
    )
    return _with_lookup_terms(record)


@dataclass(frozen=True)
class _Action:
    """One lookup a record asks for: `target` is set when the walk may follow it."""

    text: str
    target: str | None


def _actions(record: SpfRecord) -> list[_Action]:
    """The record's lookups in evaluation order: directives up to `all`, then a redirect."""
    out: list[_Action] = []
    for term in record.terms:
        if term.kind == "all":
            break
        if term.kind not in _LOOKUP_KINDS:
            continue
        follow = term.kind == "include" and term.value is not None and not _is_macro(term.value)
        out.append(
            _Action(term.text, _target(term.value) if follow and term.value is not None else None)
        )
    if record.all_qualifier is None:
        term = next((t for t in record.terms if t.kind == "redirect"), None)
        if term is not None and term.value is not None:
            follow = not _is_macro(term.value)
            out.append(_Action(term.text, _target(term.value) if follow else None))
    return out


def _with_lookup_terms(record: SpfRecord) -> SpfRecord:
    return replace(record, lookup_terms=len(_actions(record)))


def include_targets(record: SpfRecord) -> list[str]:
    """Include and followed-redirect targets without macros, in order, each once."""
    out: list[str] = []
    for action in _actions(record):
        if action.target is not None and action.target not in out:
            out.append(action.target)
    return out


def lookup_text(walk: SpfWalk | None) -> str:
    """The lookup count as shown: `"4"`, or `"at least 4"` when the walk was incomplete."""
    if walk is None:
        return "0"
    return str(walk.lookups) if walk.exact else f"at least {walk.lookups}"


# --- the walk --------------------------------------------------------------------------------

_UNAVAILABLE = frozenset(("not_provided", "refused", "lookup_failed", "truncated", "unverified"))


@dataclass(frozen=True)
class _Target:
    """What the table knows about one include/redirect target."""

    record: SpfRecord | None = None  # set when the target has exactly one SPF record
    missing: bool = False  # evidence that it has no SPF record (a permerror)
    void: bool = False  # live NXDOMAIN / no data (RFC 7208 §4.6.4 void lookup)
    why: str | None = None  # set when it could not be checked


def _spf_values(rec: RecordObs) -> list[str]:
    return [v for v in rec.values if is_spf(v)]


def _resolve(obs: Observations, target: str) -> _Target:
    rec = obs.get("spf", target)
    if rec is None or rec.state in _UNAVAILABLE:
        return _Target(why=rec.note if rec is not None and rec.note else NOT_PASTED)
    if rec.state == "missing":
        return _Target(missing=True, void=rec.source == "live")
    values = _spf_values(rec)
    if not values:
        return _Target(missing=True)
    if len(values) > 1:
        return _Target(why="it publishes more than one SPF record")
    return _Target(record=parse_spf(values[0]))


def _apex_record(domain: str, obs: Observations) -> SpfRecord | None:
    rec = obs.get("spf", domain)
    if rec is None or rec.state != "found":
        return None
    values = _spf_values(rec)
    return parse_spf(values[0]) if len(values) == 1 else None


@dataclass
class _Frame:
    name: str
    depth: int
    actions: Iterator[_Action]


def _effective_all(
    domain: str, apex: SpfRecord, obs: Observations, max_depth: int
) -> tuple[str | None, bool]:
    """The `all` qualifier that applies to unmatched mail (the record's own, else the one its
    redirect chain ends in) and whether that answer is known (False: a target not checked, a
    macro, a loop or the depth cap)."""
    record, seen = apex, {_target(domain)}
    while record.all_qualifier is None:
        if record.redirect is None:
            return None, True
        if _is_macro(record.redirect):
            return None, False
        target = _target(record.redirect)
        if target in seen or len(seen) > max_depth:
            return None, False
        found = _resolve(obs, target).record
        if found is None:
            return None, False
        record = found
        seen.add(target)
    return record.all_qualifier, True


def _add(items: list, item: object) -> None:
    if item not in items:
        items.append(item)


def spf_walk(domain: str, obs: Observations) -> SpfWalk | None:
    """Walk the include/redirect tree of `domain`'s one SPF record (iterative, capped)."""
    apex = _apex_record(domain, obs)
    if apex is None:
        return None
    caps = netpolicy.EMAIL_CAPS
    stop_at = caps.spf_max_lookups + 1
    lookups, exact, permerror = 0, True, False
    loops: list[str] = []
    missing: list[str] = []
    unverified: list[tuple[str, str]] = []
    void: list[str] = []
    per_include: dict[str, int] = {}
    top: str | None = None
    root = _target(domain)
    stack = [_Frame(root, 0, iter(_actions(apex)))]
    while stack:
        frame = stack[-1]
        action = next(frame.actions, None)
        if action is None:
            stack.pop()
            continue
        if lookups >= stop_at:  # the record already fails: stop, the count is a lower bound
            exact = False
            break
        lookups += 1
        if len(stack) == 1:
            top = action.target
        if top is not None:
            per_include[top] = per_include.get(top, 0) + 1
        target = action.target
        if target is None:
            continue
        if target in (f.name for f in stack):
            _add(loops, target)
            permerror = True
            continue
        if frame.depth + 1 > caps.spf_max_depth:
            exact = False
            continue
        found = _resolve(obs, target)
        if found.record is not None:
            stack.append(_Frame(target, frame.depth + 1, iter(_actions(found.record))))
        elif found.missing:
            _add(missing, target)
            permerror = True
            if found.void:
                _add(void, target)
        else:
            exact = False
            if all(t != target for t, _ in unverified):
                unverified.append((target, found.why or NOT_PASTED))
    return SpfWalk(
        lookups=lookups,
        exact=exact,
        loops=tuple(loops),
        missing=tuple(missing),
        unverified=tuple(unverified),
        void=tuple(void),
        effective_all=_effective_all(domain, apex, obs, caps.spf_max_depth)[0],
        per_include=per_include,
        permerror=permerror,
    )


# --- issues ------------------------------------------------------------------------------------

_ALL_RULES = {"+": "spf.all_pass", "?": "spf.all_neutral", "~": "spf.all_softfail"}


def _p(value: str) -> str:
    return clean_text(value, PARAM_MAX)


def _wide(term: SpfTerm) -> bool:
    """A very large range the record passes (`+`, written or implied); `-`, `~` and `?` on it
    authorise no sender."""
    if term.prefix is None or term.qualifier != "+":
        return False
    if term.kind == "ip4":
        return term.prefix <= WIDE_IP4_PREFIX
    return term.kind == "ip6" and term.prefix <= WIDE_IP6_PREFIX


def spf_issues(domain: str, obs: Observations, *, live: bool) -> list[Issue]:
    """The SPF issues of `domain` (spec §5.2, §8.3)."""
    rec = obs.get("spf", domain)
    if rec is None:
        return []

    def issue(rule: str, params: Mapping[str, str], raw: str, terms: tuple[str, ...] = ()) -> Issue:
        return Issue(
            rule=rule,
            domain=domain,
            record="spf",
            name=rec.name,
            params={k: _p(v) for k, v in params.items()},
            raw=clean_text(raw, SNIPPET_MAX),
            source=rec.source,
            state=rec.state,
            terms=terms,
        )

    if rec.state == "missing":
        return [issue("spf.missing", {"domain": domain}, f"(no record at {rec.name})")]
    if rec.state == "truncated":
        if rec.note != TOO_LONG_NOTE:
            return []
        value = rec.values[0] if rec.values else ""
        return [issue("spf.too_long", {"count": str(len(value.encode("utf-8")))}, value)]
    if rec.state != "found":
        return []
    values = _spf_values(rec)
    if not values:
        return [issue("spf.missing", {"domain": domain}, f"(no record at {rec.name})")]
    if len(values) > 1:
        return [issue("spf.multiple", {"count": str(len(values))}, " | ".join(values))]
    value = values[0]
    record = parse_spf(value)
    if record.length > MAX_SPF_BYTES:
        return [issue("spf.too_long", {"count": str(record.length)}, value)]
    walk = spf_walk(domain, obs)
    if walk is None:  # unreachable: one found SPF value always has a walk
        return []
    effective, known = _effective_all(domain, record, obs, netpolicy.EMAIL_CAPS.spf_max_depth)

    out: list[Issue] = []
    if record.errors:
        bad = tuple(t.text for t in record.terms if t.kind == "invalid")
        out.append(issue("spf.syntax", {"value": ", ".join(record.errors)}, value, bad))

    all_term = next((t for t in record.terms if t.kind == "all"), None)
    redirect_term = next((t for t in record.terms if t.kind == "redirect"), None)
    if all_term is not None:
        rule = _ALL_RULES.get(all_term.qualifier)
        if rule is not None:
            out.append(issue(rule, {"domain": domain}, value, (all_term.text,)))
    elif effective is not None:
        rule = _ALL_RULES.get(effective)
        if rule is not None:
            via = (redirect_term.text,) if redirect_term is not None else ()
            out.append(issue(rule, {"domain": domain}, value, via))
    elif known and not walk.permerror:
        out.append(issue("spf.no_all", {"value": value}, value))

    ptr = tuple(t.text for t in record.terms if t.kind == "ptr")
    if ptr:
        out.append(issue("spf.ptr", {"domain": domain}, value, ptr))

    count = lookup_text(walk)
    if walk.lookups > LOOKUP_LIMIT:
        out.append(issue("spf.too_many_lookups", {"count": count}, value))
    elif walk.lookups >= NEAR_LIMIT:
        out.append(issue("spf.lookups_near_limit", {"count": count}, value))

    if live and len(walk.void) > VOID_LIMIT:
        params = {"count": str(len(walk.void)), "value": ", ".join(walk.void)}
        out.append(issue("spf.void_lookups", params, value))

    wide = tuple(t.text for t in record.terms if _wide(t))
    if wide:
        out.append(issue("spf.wide_network", {"value": " ".join(wide)}, value, wide))

    for target in walk.loops:
        out.append(issue("spf.include_loop", {"target": target}, value, _naming(record, target)))
    for target in walk.missing:
        out.append(issue("spf.include_missing", {"target": target}, value, _naming(record, target)))
    for target, why in walk.unverified:
        params = {"target": target, "value": why}
        out.append(issue("spf.include_unverified", params, value, _naming(record, target)))

    if record.macros:
        out.append(issue("spf.macros", {"value": " ".join(record.macros)}, value, record.macros))
    if all_term is not None and redirect_term is not None:
        params = {"target": redirect_term.value or ""}
        out.append(issue("spf.redirect_ignored", params, value, (redirect_term.text,)))
    if record.after_all:
        params = {"value": " ".join(record.after_all)}
        out.append(issue("spf.after_all", params, value, record.after_all))
    return out


def _naming(record: SpfRecord, target: str) -> tuple[str, ...]:
    """The apex term that names `target`, when the apex record names it directly."""
    return tuple(
        t.text
        for t in record.terms
        if t.kind in ("include", "redirect") and t.value is not None and _target(t.value) == target
    )
