"""Create-time checks of a network scan: host syntax, the ownership gate and address pinning.

`validate_payload` is the network kind's `validate_payload` (R59, R60). It runs its checks in
plan decision 2's order, writes nothing, and returns the `ScanPlan` the create endpoint stores.
A host name is resolved once here; the first IPv4 address (else the first IPv6) is pinned in
`target_json.ip` and the job only ever connects to it.
"""

import asyncio
import ipaddress
import re
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any

from sqlalchemy import func, select

from app import attest, netpolicy
from app.db.models import Scan
from app.errors import ApiError
from app.jobs import kinds
from app.jobs.cancel import CancelToken
from app.jobs.events import EgressRow
from app.jobs.kinds import AttestationRecord, CreateContext, ScanPlan
from app.netpolicy import REFUSAL_COPY, Decision, Scope
from app.network import local, transport
from app.network.api_models import NetworkScanCreateIn, NetworkTargetHost
from app.textcheck import has_forbidden_controls

INVALID_MESSAGE = "That is not a single device name or IP address"
HINT_URL = "Type only the device name or IP, without http:// or a path"
HINT_PORT = "Leave the port out; add extra ports below"
HINT_ONE = "VibeScan checks one device at a time"
HINT_SPELLING = "Check the spelling"
HINT_IPV4 = "Type the address as four numbers from 0 to 255, like 192.168.1.20"

MAX_NAME = 253

_CIDR = re.compile(r"^(?:[0-9.]+|[0-9a-f.]*:[0-9a-f:.]*)/\d{1,3}$")
_RANGE = re.compile(r"^\d+(\.\d+){3}-\d+$")
_MANY = re.compile(r"[*,\s]")
_URL = re.compile(r"://|[/?#@]")
_PORT = re.compile(r"^(?:[^:\[\]]+|\[[^\]]*\]):\d+$")
_LABEL = re.compile(r"^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$")
# A last label that inet_aton would read as a number (decimal, octal or hex); no real TLD is
# numeric. `0x` alone is included: some resolvers read it as 0.
_NUMERIC_LABEL = re.compile(r"^(?:[0-9]+|0x[0-9a-f]*)$")


@dataclass(frozen=True)
class ParsedHost:
    text: str  # normalised: lower-case, no trailing dot, IDNA-encoded, compressed IP literal
    ip: str | None  # the compressed IP literal, None for a name


def _unbracket(raw: str) -> tuple[str, bool]:
    """`normalise`'s text, and whether it dropped a pair of brackets."""
    text = raw.strip().lower()
    if text.endswith("."):
        text = text[:-1]
    if text.startswith("[") and text.endswith("]"):
        return text[1:-1], True
    return text, False


def normalise(raw: str) -> str:
    """Strip, lower-case, drop one trailing dot and the brackets around an IPv6 literal."""
    return _unbracket(raw)[0]


def _refuse(hint: str) -> ApiError:
    return ApiError(422, "invalid_target", INVALID_MESSAGE, hint)


def parse_host(raw: str) -> ParsedHost:
    """One device name or IP literal, or `ApiError(422, "invalid_target")` with a hint.

    The first matching rule wins, so the hint names the most likely mistake. Brackets are
    accepted only around an IPv6 literal (spec §5.2). A name whose last label is numeric is a
    legacy address form (`127.1`, `0x7f000001`, `192.168.010.1`) that libc reads in octal or
    hex, so the device dialled would differ from the text attested: it is refused.
    """
    text, bracketed = _unbracket(raw)
    if not text or len(text) > MAX_NAME or has_forbidden_controls(text):
        raise _refuse(HINT_SPELLING)
    if _CIDR.match(text) or _RANGE.match(text) or _MANY.search(text):
        raise _refuse(HINT_ONE)
    if _URL.search(text):
        raise _refuse(HINT_URL)
    if _PORT.match(text):
        raise _refuse(HINT_PORT)
    if "%" in text:  # an IPv6 zone id names an interface, not a device
        raise _refuse(HINT_SPELLING)
    try:
        ip = ipaddress.ip_address(text)
    except ValueError:
        pass
    else:
        if bracketed and ip.version != 6:
            raise _refuse(HINT_SPELLING)
        return ParsedHost(str(ip), str(ip))
    if bracketed:
        raise _refuse(HINT_SPELLING)
    try:
        name = text.encode("idna").decode("ascii")
    except UnicodeError:
        raise _refuse(HINT_SPELLING) from None
    if len(name) > MAX_NAME or not all(_LABEL.match(label) for label in name.split(".")):
        raise _refuse(HINT_SPELLING)
    if _NUMERIC_LABEL.match(name.rsplit(".", 1)[-1]):
        raise _refuse(HINT_IPV4)
    return ParsedHost(name, None)


NET_CATEGORIES = ["exposure", "protocols", "api_auth", "rate_limit", "dos"]
LABEL_MAX = kinds.LABEL_MAX  # 120
THIS_MACHINE_KEY = "this_machine"
LOOPBACK_IP = "127.0.0.1"

_SWITCH_COPY: dict[str, tuple[str, str]] = {
    "disabled": (
        "Network checks are turned off in Settings",
        "Turn on Allow network checks under Settings → Network checks",
    ),
    "hard_off": (
        "Network checks are turned off on this computer",
        "VIBESCAN_NETWORK_OFF is set; ask whoever set up this computer",
    ),
}
REFUSAL_HINTS: dict[str, str] = {
    "target_forbidden": "Type the address of one device you own",
    "third_party_target": "Check a device or server you run yourself",
    "hosted_platform": "Check the server you run yourself instead",
    "invalid_target": HINT_SPELLING,
}
_SCOPE_RANK: dict[Scope, int] = {"loopback": 0, "private": 1, "public": 2}


def _switch_off(decision: Decision) -> ApiError:
    message, hint = _SWITCH_COPY.get(decision.reason_code, _SWITCH_COPY["disabled"])
    return ApiError(403, "network_disabled", message, hint)


def refusal(decision: Decision) -> ApiError:
    """The API error of a refused `check_target` decision: REFUSAL_COPY plus M5's hint."""
    copy = REFUSAL_COPY.get(decision.reason_code)
    if decision.allowed or copy is None:
        raise ValueError(f"not a refusal: {decision!r}")
    status, code, message = copy
    return ApiError(status, code, message, REFUSAL_HINTS.get(code, ""))


def pin(addresses: Sequence[str]) -> str:
    """The address the scan connects to: the first IPv4 one, else the first IPv6 one."""
    if not addresses:
        raise ValueError("no address to pin")
    for address in addresses:
        try:
            if ipaddress.ip_address(address).version == 4:
                return address
        except ValueError:
            continue
    return addresses[0]


def classify_addresses(addresses: Sequence[str]) -> Scope:
    """The scope of a resolved name: any refused address refuses it, the widest scope wins."""
    if not addresses:
        raise ValueError("no address to classify")
    widest: Scope = "loopback"
    for address in addresses:
        decision = netpolicy.check_target("network", address)
        if not decision.allowed:
            raise refusal(decision)
        scope = netpolicy.scope_of(decision)
        if scope is None:  # a resolver answer that is not an address
            raise refusal(Decision(False, "not_a_host", False))
        if _SCOPE_RANK[scope] > _SCOPE_RANK[widest]:
            widest = scope
    return widest


def _compressed(text: str) -> str:
    try:
        return str(ipaddress.ip_address(text))
    except ValueError:
        return text


def allowlisted(app_settings: Mapping[str, Any], host: str, ip: str) -> bool:
    """`network_allowlist` names the normalised host or the pinned IP."""
    entries = app_settings.get("network_allowlist") or []
    if not isinstance(entries, list | tuple):
        return False
    listed = {_compressed(normalise(e)) for e in entries if isinstance(e, str)}
    return _compressed(normalise(host)) in listed or _compressed(ip) in listed


def _now_z() -> str:
    return datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")


def _retyped_matches(host: str, retyped: str | None) -> bool:
    if retyped is None:
        return False
    try:
        return parse_host(retyped).text == host
    except ApiError:
        return False


async def _resolve(host: str) -> tuple[list[str], tuple[EgressRow, ...]]:
    """One lookup of `host` over an API-time egress session (R97: scan id `""`)."""
    rows: tuple[EgressRow, ...] = ()
    try:
        async with transport.open_transport(
            "", scope="private", ports=[], cancel=CancelToken()
        ) as net:
            try:
                addresses = await net.resolve(host)
            finally:
                rows = tuple(net.ledger.records)
    except transport.TargetUnresolved:
        raise ApiError(
            422,
            "target_unresolved",
            f"This computer cannot find {host}",
            "Check the name or use its IP address",
        ) from None
    return addresses, rows


def _busy(ctx: CreateContext, target_key: str) -> bool:
    with ctx.session_factory() as s:
        found = s.scalar(
            select(Scan.id)
            .where(
                Scan.kind == "network",
                Scan.status.in_(("queued", "running")),
                func.json_extract(Scan.target_json, "$.target_key") == target_key,
            )
            .limit(1)
        )
    return found is not None


async def _host_target(
    ctx: CreateContext, target: NetworkTargetHost, att: attest.AttestationIn
) -> tuple[dict[str, Any], bool, tuple[EgressRow, ...]]:
    parsed = parse_host(target.host)
    host = parsed.text
    if not _retyped_matches(host, att.retyped):
        raise ApiError(
            422, "target_mismatch", "The two addresses differ", "Type the same address twice"
        )
    decision = netpolicy.check_target("network", host)
    if not decision.allowed:
        raise refusal(decision)
    egress: tuple[EgressRow, ...] = ()
    if parsed.ip is not None:
        ips = [parsed.ip]
    elif decision.reason_code == "loopback":  # localhost and *.localhost: nothing to look up
        ips = [LOOPBACK_IP]
    else:
        ips, egress = await _resolve(host)
    scope = classify_addresses(ips)
    ip = pin(ips)
    confirmed = False
    if scope == "public":
        if not allowlisted(ctx.app_settings, host, ip):
            raise ApiError(
                403,
                "public_not_allowed",
                f"{host} is on the internet and not on your list of allowed servers",
                "Add it under Settings → Network checks → Allowed servers",
            )
        if not att.confirmed_public:
            raise ApiError(
                409,
                "public_confirmation_required",
                f"{host} is a public address ({ip})",
                "Confirm that this server is yours",
            )
        confirmed = True
    doc = {
        "mode": "host",
        "label": kinds.clamp_label("network", host),
        "host": host,
        "target_key": host,
        "ip": ip,
        "ips": ips,
        "scope": scope,
        "resolved_at": _now_z(),
    }
    return doc, confirmed, egress


async def _this_machine_target(ctx: CreateContext) -> dict[str, Any]:
    view = await asyncio.to_thread(local.local_view, ctx.settings)
    lan = [i.ip for i in view.lan if i.ip != LOOPBACK_IP]
    return {
        "mode": "this_machine",
        "label": local.SELF_LABEL,
        "host": None,
        "target_key": THIS_MACHINE_KEY,
        "ip": LOOPBACK_IP,
        "ips": [LOOPBACK_IP, *lan],
        "scope": "loopback",
        "resolved_at": None,
    }


async def validate_payload(ctx: CreateContext, body: Mapping[str, Any]) -> ScanPlan:
    """The network kind's create-time checks, in plan decision 2's order; writes nothing.

    A `pydantic.ValidationError` escapes (the create endpoint answers `validation_error`).
    """
    switch = netpolicy.network_switch(ctx.settings, ctx.app_settings)
    if not switch.allowed:
        raise _switch_off(switch)
    att = attest.check_attestation("network", body.get("attestation"))
    model = NetworkScanCreateIn.model_validate(dict(body))
    if isinstance(model.target, NetworkTargetHost):
        doc, confirmed, egress = await _host_target(ctx, model.target, att)
        retyped: bool | None = True
    else:
        doc, confirmed, egress = await _this_machine_target(ctx), False, ()
        retyped = None
    doc["probes"] = model.probes.model_dump()
    doc["custom_ports"] = list(model.custom_ports)
    if await asyncio.to_thread(_busy, ctx, doc["target_key"]):
        raise ApiError(
            409,
            "conflict",
            f"A check of {doc['label']} is already queued or running",
            "Wait for it to finish or stop it",
        )
    return ScanPlan(
        mode="network",
        categories=list(NET_CATEGORIES),
        target=doc,
        attestation=AttestationRecord(
            target=doc["target_key"],
            retyped=retyped,
            confirmed_public=confirmed,
            text_version=att.text_version,
        ),
        egress=egress,
    )
