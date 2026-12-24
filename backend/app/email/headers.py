"""A pasted email header block (spec §5.7): evidence about one message, not configuration.

Pure. Only the headers in `HEADER_NAMES` are read (others, and their folded lines, are
skipped); continuation lines are unfolded and each value is capped at `VALUE_MAX` chars. The
block mostly feeds other checks (DKIM selectors to look up or ask for) and yields three
findings at most: a SHA-1 signature, a failed authentication result, a From domain that
neither the DKIM signer nor the Return-Path aligns with.
"""

import re
from collections.abc import Mapping
from dataclasses import dataclass

from app.email.model import (
    MAX_TERMS,
    PARAM_MAX,
    RAW_SUMMARY_MAX,
    SNIPPET_MAX,
    Issue,
    RecordType,
    clean_text,
)
from app.email.mx import valid_host
from app.email.names import is_under, registrable, valid_selector

HEADER_NAMES = (
    "Authentication-Results",
    "ARC-Authentication-Results",
    "Received-SPF",
    "DKIM-Signature",
    "From",
    "Return-Path",
    "Sender",
)
VALUE_MAX = 2048
MAX_SIGNATURES = 5
MAX_RESULT_HEADERS = 10
FAILED = frozenset(("fail", "softfail", "permerror", "temperror"))
IDENTITY_PROPS = ("header.from", "header.d", "header.i", "smtp.mailfrom")

_CANONICAL = {name.lower(): name for name in HEADER_NAMES}
_RESULT_HEADERS = frozenset(("Authentication-Results", "ARC-Authentication-Results"))
_FIELD = re.compile(r"([A-Za-z0-9-]+)[ \t]*:(.*)")
_METHOD = re.compile(r"([A-Za-z][A-Za-z0-9_-]*)(?:/\d+)?=(\S+)")
_PROP = re.compile(r"([A-Za-z][A-Za-z0-9_-]*\.[A-Za-z0-9_.-]+)=(\S*)")
_ARC_INSTANCE = re.compile(r"i\s*=\s*\d+", re.IGNORECASE)
_ANGLE = re.compile(r"<([^<>]*)>")


@dataclass(frozen=True)
class DkimSig:
    d: str
    s: str
    a: str


@dataclass(frozen=True)
class AuthResult:
    """One method result; `props` holds its `header.*`/`smtp.*` properties and `"raw"`."""

    method: str
    result: str
    props: Mapping[str, str]


@dataclass(frozen=True)
class HeaderFacts:
    from_domain: str | None
    return_path_domain: str | None
    dkim: tuple[DkimSig, ...]
    results: tuple[AuthResult, ...]


def _fields(text: str) -> list[tuple[str, str]]:
    """The wanted headers as `(canonical name, unfolded value)`, in order."""
    out: list[tuple[str, str]] = []
    name: str | None = None  # the header being unfolded, or None while skipping
    parts: list[str] = []
    size = 0

    def flush() -> None:
        if name is not None:
            out.append((name, "".join(parts)[:VALUE_MAX]))

    for line in text.replace("\r\n", "\n").replace("\r", "\n").split("\n"):
        if line[:1] in (" ", "\t"):
            if name is not None and size <= VALUE_MAX:
                parts.append(line[: VALUE_MAX + 1])
                size += len(parts[-1])
            continue
        flush()
        m = _FIELD.fullmatch(line)
        name = _CANONICAL.get(m.group(1).lower()) if m is not None else None
        parts = [m.group(2)[: VALUE_MAX + 1]] if m is not None else []
        size = len(parts[0]) if parts else 0
    flush()
    return out


def _domain_of(text: str) -> str | None:
    """The domain of an address, an `@domain` or a bare domain; None when it is not one."""
    value = text.strip().strip('"').strip()
    if "@" in value:
        value = value.rsplit("@", 1)[1]
    name = value.strip().strip(">").lower().removesuffix(".")
    return name if valid_host(name) else None


def _address_domain(value: str) -> str | None:
    """The domain of the (last) address in a From/Return-Path value."""
    angles = _ANGLE.findall(value)
    if angles:
        return _domain_of(angles[-1]) if "@" in angles[-1] else None
    return _domain_of(value) if "@" in value else None


def _tags(value: str) -> dict[str, str]:
    """A DKIM tag list (RFC 6376 §3.2): blanks removed, first value of each tag kept."""
    out: dict[str, str] = {}
    for tag in value.split(";")[:MAX_TERMS]:
        name, eq, val = tag.partition("=")
        key = "".join(name.split())
        if eq and key and key not in out:
            out[key] = "".join(val.split())
    return out


def _signature(value: str) -> DkimSig | None:
    tags = _tags(value)
    d = tags.get("d", "").lower().removesuffix(".")
    if not d:
        return None
    return DkimSig(d=d, s=tags.get("s", "").lower(), a=tags.get("a", "").lower())


def _strip_comments(value: str) -> str:
    """`value` with RFC 5322 comments (nested parentheses, outside quotes) removed."""
    out: list[str] = []
    depth, quoted = 0, False
    for char in value:
        if char == '"' and depth == 0:
            quoted = not quoted
        elif not quoted and char == "(":
            depth += 1
            continue
        elif not quoted and char == ")" and depth:
            depth -= 1
            continue
        if depth == 0:
            out.append(char)
    return "".join(out)


def _is_method(clause: str) -> bool:
    """Whether `clause` is a method result; an authserv-id never contains `=`."""
    words = clause.split()
    return bool(words) and _METHOD.fullmatch(words[0]) is not None


def _results(value: str, *, arc: bool) -> list[AuthResult]:
    """The method results of one (ARC-)Authentication-Results value (RFC 8601 §2.2)."""
    clauses = _strip_comments(value).split(";")
    if arc and clauses and _ARC_INSTANCE.fullmatch(clauses[0].strip()):
        clauses = clauses[1:]  # ARC: `i=N; authserv-id; ...`
    if clauses and not _is_method(clauses[0]):
        clauses = clauses[1:]  # the authserv-id; Microsoft 365 writes none
    out: list[AuthResult] = []
    for clause in clauses[:MAX_TERMS]:
        words = clause.split()
        if not words:
            continue
        head = _METHOD.fullmatch(words[0])
        if head is None:
            continue
        props = {"raw": clean_text(" ".join(words), RAW_SUMMARY_MAX)}
        for word in words[1:MAX_TERMS]:
            prop = _PROP.fullmatch(word)
            if prop is not None and prop.group(1).lower() not in props:
                props[prop.group(1).lower()] = clean_text(prop.group(2).strip('"'), PARAM_MAX)
        out.append(AuthResult(head.group(1).lower(), head.group(2).lower(), props))
    return out


def parse_headers(text: str) -> HeaderFacts:
    """The facts of a pasted header block; never raises. Unknown lines are skipped."""
    from_domain: str | None = None
    return_path: str | None = None
    seen_from = seen_return_path = False
    signatures: list[DkimSig] = []
    results: list[AuthResult] = []
    read_signatures = read_results = 0
    for name, value in _fields(text):
        if name == "From" and not seen_from:
            seen_from, from_domain = True, _address_domain(value)
        elif name == "Return-Path" and not seen_return_path:
            seen_return_path, return_path = True, _address_domain(value)
        elif name == "DKIM-Signature" and read_signatures < MAX_SIGNATURES:
            read_signatures += 1
            sig = _signature(value)
            if sig is not None:
                signatures.append(sig)
        elif name in _RESULT_HEADERS and read_results < MAX_RESULT_HEADERS:
            read_results += 1
            results += _results(value, arc=name == "ARC-Authentication-Results")
    return HeaderFacts(from_domain, return_path, tuple(signatures), tuple(results[:MAX_TERMS]))


def header_selectors(facts: HeaderFacts, domain: str) -> list[str]:
    """Selectors of the signatures made for `domain` (or a name under it), each once."""
    out: list[str] = []
    for sig in facts.dkim:
        if is_under(sig.d, domain) and valid_selector(sig.s) and sig.s not in out:
            out.append(sig.s)
    return out


def _identities(result: AuthResult) -> list[str]:
    names = (_domain_of(result.props[p]) for p in IDENTITY_PROPS if p in result.props)
    return [n for n in names if n is not None]


def header_issues(domain: str, facts: HeaderFacts) -> list[Issue]:
    """The header-block issues for `domain` (`header.dkim_sha1`, `auth_failed`, `not_aligned`)."""

    def issue(rule: str, record: RecordType, params: Mapping[str, str], raw: str) -> Issue:
        return Issue(
            rule=rule,
            domain=domain,
            record=record,
            name=f"message:{domain}",
            params={k: clean_text(v, PARAM_MAX) for k, v in params.items()},
            raw=clean_text(raw, SNIPPET_MAX),
            source="header",
        )

    out: list[Issue] = []
    sha1: list[str] = []
    for sig in facts.dkim:
        if sig.a == "rsa-sha1" and is_under(sig.d, domain) and sig.d not in sha1:
            sha1.append(sig.d)
            raw = f"DKIM-Signature: a={sig.a}; d={sig.d}; s={sig.s}"
            out.append(issue("header.dkim_sha1", "dkim", {"domain": sig.d}, raw))
    failed: list[tuple[str, str]] = []
    for res in facts.results:
        key = (res.method, res.result)
        if res.result not in FAILED or key in failed:
            continue
        if any(is_under(name, domain) for name in _identities(res)):
            failed.append(key)
            params = {"domain": domain, "method": res.method, "result": res.result}
            out.append(issue("header.auth_failed", "dmarc", params, res.props.get("raw", "")))
    sender = facts.from_domain
    if sender is not None and is_under(sender, domain):
        others: list[str] = []
        for name in (*(sig.d for sig in facts.dkim), facts.return_path_domain):
            if name is not None and name not in others:
                others.append(name)
        org = registrable(sender)
        if others and all(registrable(name) != org for name in others):
            value = ", ".join(others)
            raw = f"From: {sender} | signed by and bounced to: {value}"
            out.append(
                issue("header.not_aligned", "dmarc", {"domain": domain, "value": value}, raw)
            )
    return out
