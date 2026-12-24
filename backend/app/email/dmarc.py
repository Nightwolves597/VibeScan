"""DMARC (RFC 7489 + DMARCbis tags): parse one record and list its issues (spec §5.3).

Pure: the check reads an `Observations` table (pasted or live) and never looks anything up.
A sub-domain without its own record falls back to the organisational domain's record when
that one is in the table (RFC 7489 §6.6.3); when it is not, nothing is reported (Plan
decision 12). External report destinations are judged in live mode only, from the
`<domain>._report._dmarc.<rua-domain>` observations the live phase made.
"""

import re
from collections.abc import Callable, Mapping
from dataclasses import dataclass

from app.email.model import (
    MAX_TERMS,
    PARAM_MAX,
    SNIPPET_MAX,
    Issue,
    Observations,
    RecordObs,
    clean_text,
)
from app.email.names import is_under, owner_name, registrable

POLICIES = ("none", "quarantine", "reject")
ENFORCING = frozenset(("quarantine", "reject"))
ALIGNMENTS = ("r", "s")
KNOWN_TAGS = frozenset(
    ("v", "p", "sp", "np", "pct", "rua", "ruf", "adkim", "aspf", "fo", "rf", "ri", "t", "psd")
)
FULL_PCT = 100

type _MakeIssue = Callable[[str, Mapping[str, str], str], Issue]

_TAG_NAME = re.compile(r"[A-Za-z][A-Za-z0-9_]*", re.ASCII)


def _tag_list(value: str) -> tuple[list[tuple[str, str]], list[str]]:
    """`name=value` pairs of a DMARC/DKIM tag-list, in order (names lower-case, both sides
    stripped), and the syntax errors found; at most `MAX_TERMS` tags are read."""
    pairs: list[tuple[str, str]] = []
    errors: list[str] = []
    for piece in value.split(";"):
        text = piece.strip()
        if not text:
            continue
        if len(pairs) >= MAX_TERMS:
            errors.append(f"more than {MAX_TERMS} tags")
            break
        name, eq, tag_value = text.partition("=")
        name = name.strip()
        if not eq or _TAG_NAME.fullmatch(name) is None:
            errors.append(f"{text} is not a tag")
            continue
        pairs.append((name.lower(), tag_value.strip()))
    return pairs, errors


def looks_like_dmarc(value: str) -> bool:
    """Some tag `v` equals `DMARC1` (case-insensitive), at any position."""
    pairs, _ = _tag_list(value)
    return any(name == "v" and tag.upper() == "DMARC1" for name, tag in pairs)


@dataclass(frozen=True)
class DmarcRecord:
    raw: str
    tags: Mapping[str, str]
    errors: tuple[str, ...]
    unknown: tuple[str, ...]
    rua: tuple[str, ...]
    ruf: tuple[str, ...]
    version_exact: bool


def _uris(value: str | None) -> tuple[str, ...]:
    if value is None:
        return ()
    return tuple(entry for entry in (e.strip() for e in value.split(",")) if entry)


def parse_dmarc(value: str) -> DmarcRecord:
    """Parse one DMARC value; never raises. Any `errors` entry makes it `dmarc.malformed`."""
    pairs, errors = _tag_list(value)
    tags: dict[str, str] = {}
    unknown: list[str] = []
    for name, tag in pairs:
        if name in tags:
            if f"{name}= appears more than once" not in errors:
                errors.append(f"{name}= appears more than once")
            continue
        tags[name] = tag
        if name not in KNOWN_TAGS and name not in unknown:
            unknown.append(name)
    version = tags.get("v")
    if version is None:
        errors.append("v=DMARC1 is missing")
    elif pairs[0][0] != "v":
        errors.append("v=DMARC1 is not the first tag")
    elif version.upper() != "DMARC1":
        errors.append(f"v={version} is not DMARC1")
    if "p" not in tags:
        errors.append("p= is missing")
    for name in ("p", "sp", "np"):
        if name in tags and tags[name].lower() not in POLICIES:
            errors.append(f"{name}={tags[name]} is not none, quarantine or reject")
    if "pct" in tags:
        pct = tags["pct"]
        if not (pct.isascii() and pct.isdigit() and int(pct) <= FULL_PCT):
            errors.append(f"pct={pct} is not a whole number from 0 to 100")
    rua, ruf = _uris(tags.get("rua")), _uris(tags.get("ruf"))
    for name, entries in (("rua", rua), ("ruf", ruf)):
        for entry in entries:
            if not entry.lower().startswith("mailto:"):
                errors.append(f"{name} entry {entry} is not a mailto: address")
    return DmarcRecord(
        raw=value,
        tags=tags,
        errors=tuple(errors),
        unknown=tuple(unknown),
        rua=rua,
        ruf=ruf,
        version_exact=version == "DMARC1",
    )


def _a_label(domain: str) -> str:
    """`domain` as the A-label live mode looks up (`.encode("idna")`); as written when it has
    no A-label form."""
    try:
        return domain.encode("idna").decode("ascii")
    except UnicodeError:
        return domain


def rua_domains(record: DmarcRecord) -> list[str]:
    """The domains of the record's `mailto:` rua addresses, lower-case A-labels, each once."""
    out: list[str] = []
    for entry in record.rua:
        if not entry.lower().startswith("mailto:"):
            continue
        address = entry[len("mailto:") :].split("!", 1)[0].strip()
        _, at, domain = address.rpartition("@")
        domain = _a_label(domain.lower().removesuffix("."))
        if at and domain and domain not in out:
            out.append(domain)
    return out


@dataclass(frozen=True)
class DmarcPolicy:
    """The policy that applies to `domain`'s mail; `inherited_from` is the org domain whose
    record supplied it (its `sp=` then applies, else its `p=`)."""

    p: str
    sp: str | None
    pct: int
    inherited_from: str | None

    @property
    def effective(self) -> str:
        if self.inherited_from is not None and self.sp is not None:
            return self.sp
        return self.p

    @property
    def enforced(self) -> bool:
        return self.effective in ENFORCING and self.pct == FULL_PCT


def _policy(record: DmarcRecord, inherited_from: str | None) -> DmarcPolicy:
    sp = record.tags.get("sp")
    return DmarcPolicy(
        p=record.tags["p"].lower(),
        sp=sp.lower() if sp is not None else None,
        pct=int(record.tags.get("pct", str(FULL_PCT))),
        inherited_from=inherited_from,
    )


def _dmarc_values(rec: RecordObs) -> list[str]:
    return [v for v in rec.values if looks_like_dmarc(v)]


def _no_record(rec: RecordObs) -> bool:
    """Evidence that the name has no DMARC record."""
    return rec.state == "missing" or (rec.state == "found" and not _dmarc_values(rec))


def _p(value: str) -> str:
    return clean_text(value, PARAM_MAX)


def dmarc_issues(
    domain: str, obs: Observations, *, live: bool
) -> tuple[list[Issue], DmarcPolicy | None]:
    """The DMARC issues of `domain` (spec §5.3, §8.3) and the policy that applies, if known."""
    name = owner_name(domain, "dmarc")
    rec = obs.get("dmarc", name)
    if rec is None:
        return [], None

    def issue(rule: str, params: Mapping[str, str], raw: str) -> Issue:
        return Issue(
            rule=rule,
            domain=domain,
            record="dmarc",
            name=rec.name,
            params={"domain": _p(domain), **{k: _p(v) for k, v in params.items()}},
            raw=clean_text(raw, SNIPPET_MAX),
            source=rec.source,
            state=rec.state,
        )

    if _no_record(rec):
        return _inherited(domain, obs, issue, rec)
    if rec.state != "found":
        return [], None
    values = _dmarc_values(rec)
    if len(values) > 1:
        return [issue("dmarc.multiple", {"count": str(len(values))}, " | ".join(values))], None
    value = values[0]
    record = parse_dmarc(value)
    if record.errors:
        return [issue("dmarc.malformed", {"value": "; ".join(record.errors)}, value)], None
    policy = _policy(record, None)

    out: list[Issue] = []
    bad_alignment = [
        f"{tag}={record.tags[tag]}"
        for tag in ("adkim", "aspf")
        if tag in record.tags and record.tags[tag].lower() not in ALIGNMENTS
    ]
    if bad_alignment:
        out.append(issue("dmarc.alignment_invalid", {"value": ", ".join(bad_alignment)}, value))
    if policy.p == "none":
        out.append(issue("dmarc.p_none", {}, value))
    elif policy.p == "quarantine":
        out.append(issue("dmarc.p_quarantine", {}, value))
    if policy.sp == "none" and policy.p != "none":
        out.append(issue("dmarc.sp_none", {}, value))
    if policy.pct < FULL_PCT:
        out.append(issue("dmarc.pct_partial", {"count": str(policy.pct)}, value))
    if not record.rua:
        out.append(issue("dmarc.no_rua", {}, value))
    if live:
        out += _unauthorised(domain, obs, record, issue, value)
    return out, policy


def _inherited(
    domain: str, obs: Observations, issue: _MakeIssue, rec: RecordObs
) -> tuple[list[Issue], DmarcPolicy | None]:
    """`domain` has no record of its own: the org domain's record applies when it has one."""
    missing = [issue("dmarc.missing", {}, f"(no record at {rec.name})")]
    org = registrable(domain)
    if org == domain:
        return missing, None
    parent = obs.get("dmarc", owner_name(org, "dmarc"))
    if parent is None or parent.state not in ("found", "missing"):
        return [], None  # the parent was not provided or could not be checked
    if _no_record(parent):
        return missing, None
    values = _dmarc_values(parent)
    record = parse_dmarc(values[0]) if len(values) == 1 else None
    if record is None or record.errors:
        return missing, None  # no single valid parent record: receivers apply no DMARC
    policy = _policy(record, org)
    value = values[0]
    out = [issue("dmarc.inherited", {"target": org, "policy": f"p={policy.effective}"}, value)]
    if policy.effective == "none":
        out.append(issue("dmarc.p_none", {}, value))
    if policy.pct < FULL_PCT:
        out.append(issue("dmarc.pct_partial", {"count": str(policy.pct)}, value))
    return out, policy


def _unauthorised(
    domain: str, obs: Observations, record: DmarcRecord, issue: _MakeIssue, value: str
) -> list[Issue]:
    """Live only: rua domains outside the org domain that did not authorise the reports."""
    org = registrable(domain)
    out: list[Issue] = []
    for target in rua_domains(record):
        if is_under(target, org):
            continue
        auth = obs.get("dmarc", owner_name(domain, "report", rua_domain=target))
        if auth is None:
            continue
        if auth.state == "missing" or (auth.state == "found" and not _dmarc_values(auth)):
            out.append(issue("dmarc.rua_unauthorised", {"target": target}, value))
    return out
