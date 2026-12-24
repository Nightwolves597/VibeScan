"""BIMI (spec §5.6): `<selector>._bimi.<d>` TXT records, shown as text and never fetched."""

import re
from collections.abc import Mapping

from app.email.model import PARAM_MAX, SNIPPET_MAX, Issue, Observations, RecordObs, clean_text
from app.email.mtasts import split_tags, starts_with_version, tag_pair

VERSION_TAG = "v=BIMI1"
URL_TAGS = ("l", "a")

_HTTPS = re.compile(r"https://\S+", re.IGNORECASE)


def parse_bimi(value: str) -> tuple[str, ...]:
    """The errors of one BIMI value (empty when it is valid); never raises."""
    tags, errors = split_tags(value)
    versioned = starts_with_version(tags, VERSION_TAG)
    body = tags[1:] if versioned else tags
    if not versioned:
        errors.insert(0, f"does not start with {VERSION_TAG}")
    seen: dict[str, int] = {}
    for pair in map(tag_pair, body):
        if pair is None or pair[0] not in URL_TAGS:
            continue
        key, url = pair
        seen[key] = seen.get(key, 0) + 1
        if url and _HTTPS.fullmatch(url) is None:
            errors.append(f"{key}= must be empty or an https:// address")
    errors += [f"{key}= appears more than once" for key, n in seen.items() if n > 1]
    return tuple(errors)


def _bimi_records(domain: str, obs: Observations) -> list[RecordObs]:
    suffix = "._bimi." + domain.lower().removesuffix(".")
    return [rec for rec in obs.of_type("bimi", domain) if rec.name.lower().endswith(suffix)]


def _issue(domain: str, rec: RecordObs, rule: str, params: Mapping[str, str]) -> Issue:
    return Issue(
        rule=rule,
        domain=domain,
        record="bimi",
        name=rec.name,
        params={k: clean_text(v, PARAM_MAX) for k, v in params.items()},
        raw=clean_text(" | ".join(rec.values), SNIPPET_MAX),
        source=rec.source,
        state=rec.state,
        selector=rec.selector,
    )


def bimi_issues(domain: str, obs: Observations, *, dmarc_enforced: bool | None) -> list[Issue]:
    """The BIMI issues of `domain`. `dmarc_enforced` None means DMARC is not known."""
    out: list[Issue] = []
    for rec in _bimi_records(domain, obs):
        if rec.state != "found":
            continue
        if len(rec.values) > 1:
            errors: tuple[str, ...] = ("more than one BIMI record",)
        else:
            errors = parse_bimi(rec.values[0]) if rec.values else ("empty record",)
        if errors:
            params = {"domain": domain, "value": ", ".join(errors)}
            out.append(_issue(domain, rec, "bimi.malformed", params))
        if dmarc_enforced is False:
            out.append(_issue(domain, rec, "bimi.without_enforcement", {"domain": domain}))
    return out
