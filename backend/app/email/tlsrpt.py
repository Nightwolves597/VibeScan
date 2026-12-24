"""TLS-RPT (spec §5.6, RFC 8460): the `_smtp._tls.<d>` TXT record."""

import re

from app.email.model import PARAM_MAX, SNIPPET_MAX, Issue, Observations, clean_text
from app.email.mtasts import split_tags, starts_with_version, tag_pair
from app.email.names import owner_name

VERSION_TAG = "v=TLSRPTv1"
URI_SHOWN_MAX = 40

_URI = re.compile(r"(?:mailto:[^\s,@]+@[^\s,@]+|https://[^\s,]+)", re.IGNORECASE)


def parse_tlsrpt(value: str) -> tuple[str, ...]:
    """The errors of one TLS-RPT value (empty when it is valid); never raises."""
    tags, errors = split_tags(value)
    versioned = starts_with_version(tags, VERSION_TAG)
    body = tags[1:] if versioned else tags
    if not versioned:
        errors.insert(0, f"does not start with {VERSION_TAG}")
    rua = [pair[1] for pair in map(tag_pair, body) if pair is not None and pair[0] == "rua"]
    if not rua:
        errors.append("no rua= tag")
    elif len(rua) > 1:
        errors.append("rua= appears more than once")
    else:
        for uri in (u.strip() for u in rua[0].split(",")):
            if _URI.fullmatch(uri) is None:
                shown = clean_text(uri, URI_SHOWN_MAX) or "(empty)"
                errors.append(f"{shown} is not a mailto: or https: address")
    return tuple(errors)


def tls_rpt_issues(domain: str, obs: Observations, *, has_mta_sts: bool) -> list[Issue]:
    """The TLS-RPT issues of `domain`: `tls_rpt.malformed`, `tls_rpt.missing`."""
    rec = obs.get("tls_rpt", owner_name(domain, "tls_rpt"))
    if rec is None:
        return []
    params = {"domain": domain}
    if rec.state == "found":
        if len(rec.values) > 1:
            errors: tuple[str, ...] = ("more than one TLS-RPT record",)
        else:
            errors = parse_tlsrpt(rec.values[0]) if rec.values else ("empty record",)
        if not errors:
            return []
        rule, raw = "tls_rpt.malformed", " | ".join(rec.values)
        params["value"] = ", ".join(errors)
    elif rec.state == "missing" and has_mta_sts:
        rule, raw = "tls_rpt.missing", f"(no record at {rec.name})"
    else:
        return []
    return [
        Issue(
            rule=rule,
            domain=domain,
            record="tls_rpt",
            name=rec.name,
            params={k: clean_text(v, PARAM_MAX) for k, v in params.items()},
            raw=clean_text(raw, SNIPPET_MAX),
            source=rec.source,
            state=rec.state,
        )
    ]
