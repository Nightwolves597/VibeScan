"""Which URLs the local attack may hit: apps on this computer only.

The host must be `localhost`, a `*.localhost` name or a loopback IP literal (127.0.0.0/8, ::1).
Names are never looked up in DNS; requests go to the loopback address directly, so a hosts-file
entry or a rebinding trick cannot point the attack at another machine.
"""

from __future__ import annotations

import ipaddress
from dataclasses import dataclass
from urllib.parse import urlsplit

MAX_URL = 2048


class TargetError(Exception):
    def __init__(self, message: str, hint: str) -> None:
        super().__init__(message)
        self.message = message
        self.hint = hint


@dataclass(frozen=True)
class Target:
    scheme: str
    host: str  # as typed, for the Host header ("localhost", "127.0.0.1", "app.localhost")
    port: int
    path: str  # start path, "/" when none
    connect_ips: tuple[str, ...]  # loopback addresses to try, in order

    @property
    def display(self) -> str:
        default = 443 if self.scheme == "https" else 80
        host = f"[{self.host}]" if ":" in self.host else self.host
        port = "" if self.port == default else f":{self.port}"
        return f"{self.scheme}://{host}{port}{self.path}"

    @property
    def host_header(self) -> str:
        default = 443 if self.scheme == "https" else 80
        host = f"[{self.host}]" if ":" in self.host else self.host
        return host if self.port == default else f"{host}:{self.port}"

    def origin_for(self, ip: str) -> str:
        literal = f"[{ip}]" if ":" in ip else ip
        return f"{self.scheme}://{literal}:{self.port}"


def _loopback_ips(host: str) -> tuple[str, ...] | None:
    h = host.lower().rstrip(".")
    if h == "localhost" or h.endswith(".localhost"):
        return ("127.0.0.1", "::1")
    try:
        addr = ipaddress.ip_address(h)
    except ValueError:
        return None
    if isinstance(addr, ipaddress.IPv6Address) and addr.ipv4_mapped is not None:
        addr = addr.ipv4_mapped
    if addr.is_loopback:
        return (str(addr),)
    return None


def parse_target(raw: str) -> Target:
    text = (raw or "").strip()
    if not text:
        raise TargetError("Enter the address of your app.", "For example http://localhost:3000")
    if len(text) > MAX_URL or any(ord(ch) < 32 or ch in " \x7f" for ch in text):
        raise TargetError("That address is not valid.", "For example http://localhost:3000")
    if "://" not in text:
        text = "http://" + text
    try:
        parts = urlsplit(text)
        port = parts.port
    except ValueError as exc:
        raise TargetError("That address is not valid.", "Check the port number.") from exc
    if parts.scheme not in ("http", "https"):
        raise TargetError(
            "Only http:// and https:// addresses work.", "For example http://localhost:3000"
        )
    if parts.username or parts.password:
        raise TargetError(
            "Leave the user name and password out of the address.", "Use just http://localhost:PORT"
        )
    host = parts.hostname or ""
    ips = _loopback_ips(host)
    if ips is None:
        raise TargetError(
            "VibeScan only attacks apps running on this computer.",
            "Use localhost or 127.0.0.1, for example http://localhost:3000. "
            "Testing a site you don't run yourself would be attacking someone else's server.",
        )
    if port is None:
        port = 443 if parts.scheme == "https" else 80
    path = parts.path or "/"
    if parts.query:
        path += "?" + parts.query
    return Target(scheme=parts.scheme, host=host, port=port, path=path, connect_ips=ips)
