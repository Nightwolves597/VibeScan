"""Passive banner parsers (spec §6.3): what a speaks-first service says about itself (no I/O).

`parse_banner(service, data)` reads the greeting a service sent before VibeScan wrote anything:
SSH identification strings, FTP/SMTP `220` replies, POP3 `+OK`, IMAP `* OK`, the MySQL
protocol-10 handshake, Telnet negotiation or a login prompt, and the VNC `RFB` version. The
plan's service name only breaks ties (a `220` greeting is FTP on port 21, SMTP on 25); the
banner itself decides. Every stored string goes through `sanitise`: bytes are decoded as
latin-1, control and bidi characters are escaped and the result is at most 200 characters.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Any

from app.textcheck import FORBIDDEN_CONTROLS

BANNER_BYTES = 1024
BANNER_TIMEOUT_S = 2.0
TEXT_MAX = 200
NAME_MAX = 64  # product and version strings

MYSQL_CLIENT_SSL = 0x0800

_FTP_HINTS = frozenset({"ftp"})
_SMTP_HINTS = frozenset({"smtp", "submission", "smtps"})
_SSH_LINE = re.compile(rb"^SSH-\d+\.\d+-(\S+)", re.M)
_RFB = re.compile(rb"^RFB (\d{3}\.\d{3})\n")
_REPLY_CODE = re.compile(rb"^\d{3}-")  # a multi-line FTP/SMTP reply goes on
_LEADING_VERSION = re.compile(r"\d+(?:\.\d+)*")
_PRODUCT_NAMES = (
    "vsFTPd",
    "ProFTPD",
    "Pure-FTPd",
    "FileZilla Server",
    "Postfix",
    "Exim",
    "Sendmail",
    "Dovecot",
    "Courier",
    "Cyrus",
)
_CANONICAL = {name.lower(): name for name in _PRODUCT_NAMES}
_PRODUCTS = re.compile(
    rf"\b({'|'.join(map(re.escape, _PRODUCT_NAMES))})\b(?:[ /]v?(\d+(?:\.\d+)+[\w.-]*))?",
    re.I,
)
# Telnet IAC followed by SB, WILL, WONT, DO or DONT
_TELNET_NEGOTIATION = re.compile(rb"\xff[\xfa-\xfe]")


@dataclass(frozen=True)
class BannerFacts:
    service: str
    product: str | None
    version: str | None
    banner: str | None
    facts: dict[str, Any] = field(default_factory=dict)


def _escape_char(ch: str) -> str:
    code = ord(ch)
    if code < 0x100:
        return f"\\x{code:02x}"
    if code < 0x10000:
        return f"\\u{code:04x}"
    return f"\\U{code:08x}"


def _escape(text: str, limit: int) -> str:
    """`text` with forbidden characters escaped, cut to `limit` characters at a whole escape."""
    out: list[str] = []
    size = 0
    for ch in text:
        piece = _escape_char(ch) if FORBIDDEN_CONTROLS.fullmatch(ch) else ch
        if size + len(piece) > limit:
            break
        out.append(piece)
        size += len(piece)
    return "".join(out)


def sanitise(data: bytes) -> str:
    """`data` decoded as latin-1 with control and bidi characters escaped; ≤ 200 characters."""
    return _escape(data[: TEXT_MAX * 4].decode("latin-1"), TEXT_MAX)


def _name(text: str | bytes) -> str:
    raw = text.decode("latin-1") if isinstance(text, bytes) else text
    return _escape(raw, NAME_MAX)


def banner_complete(data: bytes) -> bool:
    """True once `data` holds a whole greeting, so the read can stop before its timeout.

    Complete: a full MySQL handshake packet, a Telnet login prompt, or text ending in a line
    break that is not a `NNN-` continuation of a multi-line reply.
    """
    if len(data) >= 5 and data[3] == 0 and data[4] == 0x0A:
        return len(data) >= 4 + int.from_bytes(data[:3], "little")
    if b"login:" in data.lower():
        return True
    if not data.endswith(b"\n"):
        return False
    last = data.rstrip(b"\r\n").rsplit(b"\n", 1)[-1]
    return _REPLY_CODE.match(last.lstrip()) is None


def _ssh(match: re.Match[bytes]) -> tuple[str, str | None]:
    software = match.group(1).decode("latin-1")
    if "_" in software:
        product, version = software.split("_", 1)
        return _name(product), _name(version) or None
    product, sep, tail = software.rpartition("-")
    if sep and product and tail[:1].isdigit():
        return _name(product), _name(tail)
    return _name(software), None


def _mysql(data: bytes) -> BannerFacts | None:
    """A protocol-10 handshake: version string and the CLIENT_SSL capability bit."""
    if len(data) < 6 or data[3] != 0 or data[4] != 0x0A:
        return None
    payload = data[4 : 4 + int.from_bytes(data[:3], "little")]
    end = payload.find(b"\x00", 1)
    if end < 0:
        return None
    raw = payload[1:end].decode("latin-1")
    if not raw[:1].isdigit():
        return None
    facts: dict[str, Any] = {}
    rest = payload[end + 1 :]  # connection id (4), salt (8), filler (1), capabilities (2)
    if len(rest) >= 15:
        facts["mysql_ssl"] = bool(int.from_bytes(rest[13:15], "little") & MYSQL_CLIENT_SSL)
    product = "MySQL"
    text = raw
    if "mariadb" in raw.lower():
        product = "MariaDB"
        text = raw.removeprefix("5.5.5-")
    found = _LEADING_VERSION.match(text)
    version = _name(found.group() if found else text)
    return BannerFacts("mysql", product, version, _escape(raw, TEXT_MAX), facts)


def _known_product(text: str) -> tuple[str | None, str | None]:
    found = _PRODUCTS.search(text)
    if found is None:
        return None, None
    product = _CANONICAL.get(found.group(1).lower(), found.group(1))
    version = found.group(2)
    return product, _name(version) if version else None


def _greeting_service(hint: str, first: bytes, text: str) -> str | None:
    lowered = text.lower()
    if first.startswith((b"220 ", b"220-")):
        if hint in _FTP_HINTS:
            return "ftp"
        if hint in _SMTP_HINTS:
            return "smtp"
        if "smtp" in lowered:
            return "smtp"
        if "ftp" in lowered:
            return "ftp"
        return None
    if first.startswith(b"+OK"):
        return "pop3"
    if first.startswith((b"* OK", b"* PREAUTH")):
        return "imap"
    return None


def parse_banner(service: str, data: bytes) -> BannerFacts:
    """What the greeting `data` identifies; `service` (the plan's name) when it says nothing."""
    found = identify_banner(service, data)
    if found is not None:
        return found
    return BannerFacts(service, None, None, sanitise(data.rstrip(b"\r\n")) if data else None, {})


def identify_banner(service: str, data: bytes) -> BannerFacts | None:
    """What a rule positively recognised in the greeting `data`; None when no rule matched.

    `service` (the plan's name) only breaks the `220` FTP/SMTP tie; it is never the answer
    on its own, so an unrecognised greeting on a mail or FTP port identifies nothing.
    """
    if not data:
        return None
    if (ssh := _SSH_LINE.search(data[:BANNER_BYTES])) is not None:
        product, version = _ssh(ssh)
        return BannerFacts("ssh", product, version, sanitise(ssh.group(0)), {})
    if (mysql := _mysql(data)) is not None:
        return mysql
    if (rfb := _RFB.match(data)) is not None:
        version = rfb.group(1).decode("ascii")
        return BannerFacts("vnc", None, None, f"RFB {version}", {"rfb": version})
    banner = sanitise(data.rstrip(b"\r\n"))
    if data[:1] == b"\xff" or _TELNET_NEGOTIATION.search(data):
        return BannerFacts("telnet", None, None, banner, {"telnet": True})
    text = data.decode("latin-1")
    first = data.lstrip().split(b"\n", 1)[0]
    found = _greeting_service(service, first, text)
    if found is not None:
        product, version = _known_product(text)
        return BannerFacts(found, product, version, banner, {})
    if b"login:" in data.lower():
        return BannerFacts("telnet", None, None, banner, {"telnet": True})
    return None
