"""MX (spec §5.5, RFC 7505 null MX): parse `"<pref> <host>"` values and list their issues.

Pure. MX hosts are never resolved. Pasted MX is presence only: `mx.missing` needs a live
lookup that proved the absence.
"""

import re
from collections.abc import Mapping
from dataclasses import dataclass

from app.email.model import MAX_TERMS, PARAM_MAX, SNIPPET_MAX, Issue, Observations, clean_text
from app.email.spf import is_spf

MAX_PREF = 65_535
NULL_HOST = "."
CLOSED_SPF = "v=spf1 -all"
NO_SPF = "no SPF record"
HOST_MAX = 253

_ENTRY = re.compile(r"(\d{1,5})\s+(\S+)")
_HOST_LABEL = re.compile(r"[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9_])?", re.ASCII)
# States that say something about the SPF record; others mean "not known".
_SPF_KNOWN = frozenset(("found", "missing"))


@dataclass(frozen=True)
class MxEntry:
    pref: int
    host: str  # lower-case, no trailing dot; "." for a null MX


def valid_host(name: str) -> bool:
    """A host name of at least two labels (letters, digits, `-`, `_`), lower-case."""
    labels = name.split(".")
    return (
        len(name) <= HOST_MAX
        and len(labels) >= 2
        and all(_HOST_LABEL.fullmatch(label) for label in labels)
    )


def parse_mx(value: str) -> MxEntry | None:
    """`"<0..65535> <host>"` as an `MxEntry`, or None when it is not one."""
    m = _ENTRY.fullmatch(value.strip())
    if m is None or int(m.group(1)) > MAX_PREF:
        return None
    host = m.group(2).lower()
    if host == NULL_HOST:
        return MxEntry(int(m.group(1)), NULL_HOST)
    host = host.removesuffix(".")
    return MxEntry(int(m.group(1)), host) if valid_host(host) else None


def _entries(values: tuple[str, ...]) -> list[MxEntry]:
    return [e for e in (parse_mx(v) for v in values[:MAX_TERMS]) if e is not None]


def has_mx(obs: Observations, domain: str) -> bool | None:
    """True: at least one usable MX host; False: the MX record is missing; None: not known."""
    rec = obs.get("mx", domain)
    if rec is None:
        return None
    if rec.state == "missing":
        return False
    if rec.state == "found" and any(e.host != NULL_HOST for e in _entries(rec.values)):
        return True
    return None


def _spf_open(domain: str, obs: Observations) -> str | None:
    """The apex SPF value when it is not exactly `v=spf1 -all` (`NO_SPF` when the domain has
    none); None when it is closed or not known."""
    rec = obs.get("spf", domain)
    if rec is None or rec.state not in _SPF_KNOWN:
        return None
    values = [v for v in rec.values if is_spf(v)] if rec.state == "found" else []
    if not values:
        return NO_SPF
    for value in values:
        if " ".join(value.split()).lower() != CLOSED_SPF:
            return value
    return None


def mx_issues(domain: str, obs: Observations) -> list[Issue]:
    """The MX issues of `domain`: `mx.null`, `mx.null_spf_open`, `mx.missing` (live only)."""
    rec = obs.get("mx", domain)
    if rec is None:
        return []

    def issue(rule: str, params: Mapping[str, str], raw: str) -> Issue:
        return Issue(
            rule=rule,
            domain=domain,
            record="mx",
            name=rec.name,
            params={k: clean_text(v, PARAM_MAX) for k, v in params.items()},
            raw=clean_text(raw, SNIPPET_MAX),
            source=rec.source,
            state=rec.state,
        )

    if rec.state == "missing":
        if rec.source != "live":
            return []
        return [issue("mx.missing", {"domain": domain}, f"(no record at {rec.name})")]
    if rec.state != "found" or len(rec.values) != 1:
        return []
    if parse_mx(rec.values[0]) != MxEntry(0, NULL_HOST):
        return []
    raw = rec.values[0]
    out = [issue("mx.null", {"domain": domain}, raw)]
    spf = _spf_open(domain, obs)
    if spf is not None:
        out.append(issue("mx.null_spf_open", {"domain": domain, "value": spf}, raw))
    return out
