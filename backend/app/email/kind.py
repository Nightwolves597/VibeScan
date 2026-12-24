"""The `email` scan kind's request side (spec §10.1, contract R59/R60): validation only.

`validate_payload` is a plain function (the foundation runs it in a worker thread); it reads
the request and the settings it is handed, writes nothing and opens no connection.
"""

from collections.abc import Mapping, Sequence
from typing import Any

from app.attest import check_attestation
from app.email.api_models import EmailCreateIn
from app.email.model import MAX_PASTE_CHARS, RAW_SUMMARY_MAX, clean_text
from app.email.names import NAME_SHOWN_MAX, NameRefused, normalise_domain, valid_selector
from app.email.paste import parse_paste
from app.errors import ApiError
from app.jobs.kinds import AttestationRecord, CreateContext, ScanPlan
from app.netpolicy import dns_live_allowed

STATEMENT_ID = "email-v1"
DOMAIN_HINT = "Check the spelling, or paste the records instead"
LABEL_MAX = 120

VALIDATION_MESSAGE = "Request validation failed"
PASTE_TOO_LARGE = (
    "The pasted text is longer than 65,536 characters",
    "Paste only the DNS records, not the whole page",
)
LIVE_DISABLED = (
    "Live DNS lookups are turned off",
    "Turn on Allow live DNS lookups in Settings, or paste the records instead",
)
LIVE_HARD_OFF = (  # R106: the hard off covers live DNS too
    "Live DNS lookups are turned off on this computer by VIBESCAN_NETWORK_OFF",
    "Paste the records instead",
)
PASTE_EMPTY = (
    "Nothing in the pasted text looks like a DNS record",
    "Paste the output of nslookup -type=txt, dig TXT or your DNS host's record list.",
)
PASTE_UNATTRIBUTED = (
    "Some records do not say which domain they belong to",
    "Paste dig or nslookup output, or check one domain at a time.",
)


def label_for(domains: Sequence[str]) -> str:
    """`"Email · a.dev"`, `"Email · a.dev +2"`; over 120 characters cut to 119 plus `…` (R94)."""
    label = f"Email · {domains[0]}" if domains else "Email check"
    if len(domains) > 1:
        label += f" +{len(domains) - 1}"
    if len(label) > LABEL_MAX:
        label = label[: LABEL_MAX - 1] + "…"
    return label


def normalise_domains(raw: Sequence[str], *, live: bool) -> list[str]:
    """Each domain as its A-label, de-duplicated with order kept; a refusal is a 422."""
    out: list[str] = []
    for text in raw:
        try:
            name = normalise_domain(text, live=live)
        except NameRefused as exc:
            raise ApiError(422, "domain_not_allowed", exc.message, DOMAIN_HINT) from None
        if name not in out:
            out.append(name)
    return out


def _invalid(hint: str) -> ApiError:
    return ApiError(422, "validation_error", VALIDATION_MESSAGE, hint)


def _declared_absent(
    raw: Mapping[str, Sequence[str]], domains: Sequence[str], *, live: bool
) -> dict[str, list[str]]:
    out: dict[str, list[str]] = {}
    for key, types in raw.items():
        try:
            name = normalise_domain(key, live=live)
        except NameRefused:
            name = None
        if name is None or name not in domains:
            shown = clean_text(key.strip(), NAME_SHOWN_MAX)
            raise _invalid(f"target.declared_absent: {shown} is not one of the domains")
        merged = out.setdefault(name, [])
        merged.extend(t for t in types if t not in merged)
    return out


def _selectors(raw: Sequence[str]) -> list[str]:
    out: list[str] = []
    for text in raw:
        selector = text.lower()
        if not valid_selector(selector):
            shown = clean_text(text, NAME_SHOWN_MAX)
            raise _invalid(f"target.selectors: {shown} is not a valid DKIM selector")
        if selector not in out:
            out.append(selector)
    return out


def validate_payload(ctx: CreateContext, body: Mapping[str, Any]) -> ScanPlan:
    """Check an email create request in the spec §10.1 order (attestation first, the paste
    size after the domains and the live switch) and plan its scan."""
    att = check_attestation("email", body.get("attestation"))
    target = EmailCreateIn.model_validate(body).target
    pasted = target.pasted
    live = target.mode == "live"
    domains = normalise_domains(target.domains, live=live)
    declared = _declared_absent(target.declared_absent, domains, live=live)
    selectors = _selectors(target.selectors)
    if live and ctx.settings.network_off:
        raise ApiError(403, "dns_live_disabled", *LIVE_HARD_OFF)
    if live and not dns_live_allowed(ctx.app_settings):
        raise ApiError(403, "dns_live_disabled", *LIVE_DISABLED)
    if pasted is not None and len(pasted) > MAX_PASTE_CHARS:
        raise ApiError(422, "paste_too_large", *PASTE_TOO_LARGE)
    if not live:
        if pasted is None or not pasted.strip():
            raise ApiError(422, "paste_empty", *PASTE_EMPTY)
        result = parse_paste(pasted, domains, declared_absent=declared)
        if result.unattributed and len(domains) >= 2:
            raise ApiError(422, "paste_unattributed", *PASTE_UNATTRIBUTED)
        recognised = [r for r in result.records if r.source != "declared_absent"]
        if not recognised and result.headers is None:
            raise ApiError(422, "paste_empty", *PASTE_EMPTY)
    return ScanPlan(
        mode="email",
        categories=["email_auth"],
        target={
            "label": label_for(domains),
            "domains": domains,
            "mode": target.mode,
            "pasted": pasted or "",
            "declared_absent": {} if live else declared,
            "selectors": selectors,
            "source_scan_id": target.source_scan_id,
        },
        attestation=AttestationRecord(",".join(domains), None, None, att.text_version),
    )


def public_target(target: Mapping[str, Any]) -> dict[str, Any]:
    """The target as `ScanOut.target` shows it: `pasted` cut to 2 KiB plus its full length."""
    out = dict(target)
    pasted = out.get("pasted")
    if isinstance(pasted, str):
        out["pasted"] = pasted[:RAW_SUMMARY_MAX]
        out["pasted_chars"] = len(pasted)
    return out


def result_shape(summary: Mapping[str, Any]) -> dict[str, Any] | None:
    """`ScanOut.email`: the summary's `email` block when it is an object."""
    block = summary.get("email")
    return block if isinstance(block, dict) else None
