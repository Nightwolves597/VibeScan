"""MTA-STS (spec §5.6, RFC 8461): the `_mta-sts.<d>` TXT record and the pasted policy file.

Pure. The policy file is only ever pasted; it is never fetched.
"""

import re
from collections.abc import Mapping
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
from app.email.mx import valid_host
from app.email.names import owner_name

VERSION_TAG = "v=STSv1"
MODES = ("enforce", "testing", "none")
MAX_AGE_MAX = 31_557_600
ERROR_SHOWN_MAX = 40

_ID = re.compile(r"[A-Za-z0-9]{1,32}")
_TAG = re.compile(r"([A-Za-z0-9_.-]+)[ \t]*=[ \t]*(.*)", re.DOTALL)
_LINE = re.compile(r"([A-Za-z0-9_]+):[ \t]*(.*)")


@dataclass(frozen=True)
class StsTxt:
    errors: tuple[str, ...]
    id: str | None


@dataclass(frozen=True)
class StsPolicy:
    errors: tuple[str, ...]
    mode: str | None
    mx: tuple[str, ...]
    max_age: int | None


def _shown(text: str) -> str:
    return clean_text(text, ERROR_SHOWN_MAX)


def tag_pair(tag: str) -> tuple[str, str] | None:
    """`name=value` as `(name, stripped value)`, or None when the tag has no `=`."""
    m = _TAG.fullmatch(tag)
    return None if m is None else (m.group(1), m.group(2).strip())


def starts_with_version(tags: list[str], version: str) -> bool:
    """True when the first tag is exactly `version` (blanks around `=` allowed)."""
    return bool(tags) and tags[0].replace(" ", "").replace("\t", "") == version


def split_tags(value: str) -> tuple[list[str], list[str]]:
    """`value` split on `;` into stripped, non-empty tags (at most `MAX_TERMS`), and errors."""
    tags = [t.strip() for t in value.split(";")]
    tags = [t for t in tags if t]
    errors: list[str] = []
    if len(tags) > MAX_TERMS:
        errors.append(f"more than {MAX_TERMS} tags")
        tags = tags[:MAX_TERMS]
    return tags, errors


def parse_sts_txt(value: str) -> StsTxt:
    """Parse one `_mta-sts` TXT value; never raises."""
    tags, errors = split_tags(value)
    versioned = starts_with_version(tags, VERSION_TAG)
    body = tags[1:] if versioned else tags
    if not versioned:
        errors.insert(0, f"does not start with {VERSION_TAG}")
    ids: list[str] = []
    for tag in body:
        pair = tag_pair(tag)
        if pair is None:
            errors.append(f"{_shown(tag)} is not name=value")
        elif pair[0] == "id":
            ids.append(pair[1])
    if not ids:
        errors.append("no id= tag")
    elif len(ids) > 1:
        errors.append("id= appears more than once")
    elif _ID.fullmatch(ids[0]) is None:
        errors.append("id= must be 1 to 32 letters and digits")
    good = ids[0] if len(ids) == 1 and _ID.fullmatch(ids[0]) else None
    return StsTxt(tuple(errors), good)


def _mx_pattern_ok(pattern: str) -> bool:
    name = pattern.lower().removesuffix(".")
    name = name[2:] if name.startswith("*.") else name
    return valid_host(name)


def parse_sts_policy(text: str) -> StsPolicy:
    """Parse a pasted MTA-STS policy file (`key: value` lines); never raises."""
    lines = [line.strip() for line in text.replace("\r\n", "\n").replace("\r", "\n").split("\n")]
    lines = [line for line in lines if line]
    errors: list[str] = []
    if len(lines) > MAX_TERMS:
        errors.append(f"more than {MAX_TERMS} lines")
        lines = lines[:MAX_TERMS]
    fields: dict[str, list[str]] = {}
    for line in lines:
        m = _LINE.fullmatch(line)
        if m is None:
            errors.append(f"{_shown(line)} is not key: value")
            continue
        fields.setdefault(m.group(1), []).append(m.group(2).strip())
    for key in ("version", "mode", "max_age"):
        if len(fields.get(key, [])) > 1:
            errors.append(f"{key} appears more than once")
    version = fields.get("version", [None])[0]
    if version is None:
        errors.append("no version line")
    elif version != "STSv1":
        errors.append("version must be STSv1")
    mode = fields.get("mode", [None])[0]
    if mode is None:
        errors.append("no mode line")
    elif mode not in MODES:
        errors.append("mode must be enforce, testing or none")
        mode = None
    patterns = fields.get("mx", [])
    if not patterns:
        errors.append("no mx line")
    errors += [f"mx {_shown(p)} is not a host name" for p in patterns if not _mx_pattern_ok(p)]
    max_age: int | None = None
    raw_age = fields.get("max_age", [None])[0]
    if raw_age is None:
        errors.append("no max_age line")
    elif not raw_age.isascii() or not raw_age.isdigit() or int(raw_age) > MAX_AGE_MAX:
        errors.append(f"max_age must be a whole number from 0 to {MAX_AGE_MAX}")
    else:
        max_age = int(raw_age)
    mx = tuple(p.lower().removesuffix(".") for p in patterns if _mx_pattern_ok(p))
    return StsPolicy(tuple(errors), mode, mx, max_age)


def _issue(domain: str, rec: RecordObs, rule: str, params: Mapping[str, str], raw: str) -> Issue:
    return Issue(
        rule=rule,
        domain=domain,
        record=rec.type,
        name=rec.name,
        params={k: clean_text(v, PARAM_MAX) for k, v in params.items()},
        raw=clean_text(raw, SNIPPET_MAX),
        source=rec.source,
        state=rec.state,
    )


def _txt_errors(values: tuple[str, ...]) -> list[str]:
    if len(values) > 1:
        return ["more than one MTA-STS record"]
    return list(parse_sts_txt(values[0]).errors) if values else ["empty record"]


def mta_sts_issues(domain: str, obs: Observations, *, has_mx: bool | None) -> list[Issue]:
    """The MTA-STS issues of `domain`: the TXT record, then the pasted policy file."""
    out: list[Issue] = []
    txt = obs.get("mta_sts", owner_name(domain, "mta_sts"))
    if txt is not None and txt.state == "found":
        errors = _txt_errors(txt.values)
        if errors:
            params = {"domain": domain, "value": ", ".join(errors)}
            out.append(_issue(domain, txt, "mta_sts.malformed", params, " | ".join(txt.values)))
    elif txt is not None and txt.state == "missing" and has_mx is True:
        raw = f"(no record at {txt.name})"
        out.append(_issue(domain, txt, "mta_sts.missing", {"domain": domain}, raw))
    policy = obs.get("mta_sts_policy", f"mta-sts.{domain}")
    if policy is None or policy.state != "found" or not policy.values:
        return out
    text = policy.values[0]
    parsed = parse_sts_policy(text)
    if parsed.errors:
        params = {"domain": domain, "value": ", ".join(parsed.errors)}
        out.append(_issue(domain, policy, "mta_sts.policy_malformed", params, text))
    elif parsed.mode == "testing":
        out.append(_issue(domain, policy, "mta_sts.testing", {"domain": domain}, text))
    elif parsed.mode == "none":
        out.append(_issue(domain, policy, "mta_sts.disabled", {"domain": domain}, text))
    return out
