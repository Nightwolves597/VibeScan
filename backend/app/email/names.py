"""Domain names for the email module (spec §5.8): normalising, owner names, selectors.

`normalise_domain` is what a user-typed domain goes through; `normalise_target` is for a name
taken from a record (an SPF include, a DMARC rua domain), which may start with one service
label such as `_spf`. In live mode both end in `netpolicy.check_target("email", name)`, so a
private name is never looked up. Pasted mode accepts reserved names (nothing is sent).
"""

import ipaddress
import re
from typing import Literal

from app import netpolicy
from app.email.model import clean_text

RefusalCode = Literal["invalid_name", "ip_literal", "reserved_name"]
REFUSAL_TEXT: dict[str, str] = {
    "invalid_name": "is not a valid domain name",
    "ip_literal": "is an IP address, not a domain",
    "reserved_name": "is a private name, so it cannot be looked up",
}
NAME_SHOWN_MAX = 80
NAME_MAX = 253
LABEL_MAX = 63

_LABEL = re.compile(r"[a-z0-9](?:[a-z0-9-]*[a-z0-9])?", re.ASCII)
_FORBIDDEN_INSIDE = frozenset("/:@")


class NameRefused(ValueError):
    """A name that cannot be checked; `message` is shown to the user as is."""

    def __init__(self, code: RefusalCode, name: str) -> None:
        self.code = code
        self.name = clean_text(name, NAME_SHOWN_MAX)
        self.message = f"{self.name} {REFUSAL_TEXT[code]}"
        super().__init__(self.message)


def _labels_ok(name: str, *, service_label: bool) -> bool:
    labels = name.split(".")
    if len(name) > NAME_MAX or len(labels) < 2:
        return False
    for index, label in enumerate(labels):
        core = label[1:] if service_label and index == 0 and label.startswith("_") else label
        if not 1 <= len(label) <= LABEL_MAX or _LABEL.fullmatch(core) is None:
            return False
    return not labels[-1].isdigit()


def _normalise(text: str, *, live: bool, service_label: bool) -> str:
    shown = text.strip()
    name = shown[1:] if shown.startswith("@") else shown
    name = name[:-1] if name.endswith(".") else name
    try:
        ipaddress.ip_address(name)
    except ValueError:
        pass
    else:
        raise NameRefused("ip_literal", shown)
    if not name or any(c in _FORBIDDEN_INSIDE or c.isspace() for c in name):
        raise NameRefused("invalid_name", shown)
    try:
        name = name.lower().encode("idna").decode("ascii")
    except UnicodeError:
        raise NameRefused("invalid_name", shown) from None
    if not _labels_ok(name, service_label=service_label):
        raise NameRefused("invalid_name", shown)
    if live:
        decision = netpolicy.check_target("email", name)
        if not decision.allowed:
            code = decision.reason_code
            raise NameRefused(
                code if code in ("reserved_name", "ip_literal") else "invalid_name", shown
            )
    return name


def normalise_domain(text: str, *, live: bool) -> str:
    """A user-typed domain as its lower-case A-label form, or `NameRefused`."""
    return _normalise(text, live=live, service_label=False)


def normalise_target(text: str) -> str:
    """A name taken from a record, judged by the live rules; one leading `_` label allowed."""
    return _normalise(text, live=True, service_label=True)


SELECTOR_RE = re.compile(
    r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)*$"
)


def valid_selector(s: str) -> bool:
    return SELECTOR_RE.fullmatch(s) is not None and all(len(lb) <= LABEL_MAX for lb in s.split("."))


OwnerPrefix = Literal["apex", "dmarc", "dkim", "mta_sts", "tls_rpt", "bimi", "report"]
_FIXED_PREFIX: dict[str, str] = {
    "dmarc": "_dmarc.",
    "mta_sts": "_mta-sts.",
    "tls_rpt": "_smtp._tls.",
}


def owner_name(
    domain: str,
    prefix: OwnerPrefix,
    *,
    selector: str | None = None,
    rua_domain: str | None = None,
) -> str:
    """The query name of one record of `domain`, built from fixed prefixes only."""
    if prefix == "apex":
        return domain
    if prefix in _FIXED_PREFIX:
        return _FIXED_PREFIX[prefix] + domain
    if prefix == "dkim":
        if selector is None or not valid_selector(selector):
            raise ValueError(f"invalid DKIM selector {selector!r}")
        return f"{selector}._domainkey.{domain}"
    if prefix == "bimi":
        sel = "default" if selector is None else selector
        if not valid_selector(sel):
            raise ValueError(f"invalid BIMI selector {sel!r}")
        return f"{sel}._bimi.{domain}"
    if prefix == "report":
        if not rua_domain:
            raise ValueError("a report owner name needs the rua domain")
        return f"{domain}._report._dmarc.{rua_domain}"
    raise ValueError(f"unknown owner prefix {prefix!r}")


# A heuristic, not the Public Suffix List: the card says "parent domain guessed as ...".
MULTI_LABEL_SUFFIXES: frozenset[str] = frozenset(
    (
        "co.uk org.uk ac.uk gov.uk me.uk ltd.uk plc.uk com.au net.au org.au edu.au gov.au "
        "co.nz org.nz co.jp ne.jp or.jp com.br net.br com.cn com.hk com.sg com.my co.in net.in "
        "org.in co.za com.mx com.ar com.tr com.sa com.eg com.pk co.il co.kr com.tw com.ua "
        "com.vn com.ph co.id"
    ).split()
)
_COUNTRY_SECOND_LEVEL = frozenset(("gov", "edu", "ac"))


def _is_multi_label_suffix(last_two: list[str]) -> bool:
    second, tld = last_two
    if f"{second}.{tld}" in MULTI_LABEL_SUFFIXES:
        return True
    return second in _COUNTRY_SECOND_LEVEL and len(tld) == 2 and tld.isalpha()


def registrable(domain: str) -> str:
    """The organisational domain guessed from `domain` (last two labels, or three)."""
    name = domain.lower()
    name = name[:-1] if name.endswith(".") else name
    labels = name.split(".")
    if len(labels) <= 2:
        return name
    keep = 3 if _is_multi_label_suffix(labels[-2:]) else 2
    return ".".join(labels[-keep:])


def is_under(name: str, domain: str) -> bool:
    """True when `name` is `domain` or a name below it (case-insensitive, trailing dot ignored)."""
    a = name.lower().removesuffix(".")
    b = domain.lower().removesuffix(".")
    return a == b or a.endswith("." + b)
