"""What a honeypot saw: events in memory and as JSON lines, attacker stats, blocking.

Everything here comes from attackers, so text is cut to a fixed length and the log is capped.
"""

from __future__ import annotations

import ipaddress
import json
import os
import time
from collections import Counter, deque
from pathlib import Path
from typing import Any

KEEP_EVENTS = 5000
MAX_TEXT = 300
WINDOW_S = 60.0
BLOCK_S = 3600.0
MAX_TRACKED_IPS = 5000
HIDDEN = "(hidden)"


def clean_ip(raw: str) -> str:
    """The plain form of a peer address: no zone, IPv4 out of its IPv6 wrapping."""
    try:
        addr = ipaddress.ip_address(raw.split("%", 1)[0])
    except ValueError:
        return raw[:64]
    mapped = getattr(addr, "ipv4_mapped", None)
    return str(mapped or addr)


def clip(value: str | bytes | None) -> str | None:
    if value is None:
        return None
    if isinstance(value, bytes):
        value = value.decode("utf-8", "replace")
    # A lone surrogate could not be written as UTF-8.
    value = value.encode("utf-8", "replace").decode("utf-8")
    return value if len(value) <= MAX_TEXT else value[:MAX_TEXT] + "…"


class Recorder:
    def __init__(
        self,
        path: Path,
        *,
        alert_after: int = 5,
        response: str = "watch",
        keep_passwords: bool = True,
    ) -> None:
        self.path = path
        self.alert_after = alert_after
        self.response = response
        self.keep_passwords = keep_passwords
        self.testing = False  # a test attack from this computer is running
        self.dropped = 0  # connections refused because the address is blocked
        self.events: deque[dict[str, Any]] = deque(maxlen=KEEP_EVENTS)
        self._recent: dict[str, deque[float]] = {}
        self._blocked: dict[str, float] = {}
        self._lines = 0
        self._next = 1
        self._load()

    # -- storage ---------------------------------------------------------------------------

    def _load(self) -> None:
        try:
            with self.path.open(encoding="utf-8") as f:
                for line in f:
                    self._lines += 1
                    try:
                        event = json.loads(line)
                    except ValueError:
                        continue  # a line cut short by a crash
                    if isinstance(event, dict) and isinstance(event.get("n"), int):
                        self.events.append(event)
        except OSError:
            return
        if self.events:
            self._next = self.events[-1]["n"] + 1

    def _write(self, event: dict[str, Any]) -> None:
        try:
            if self._lines >= KEEP_EVENTS * 2:
                tmp = self.path.with_suffix(".tmp")
                tmp.write_text("".join(json.dumps(e) + "\n" for e in self.events), "utf-8")
                os.replace(tmp, self.path)
                self._lines = len(self.events)
                return
            self.path.parent.mkdir(parents=True, exist_ok=True)
            with self.path.open("a", encoding="utf-8") as f:
                f.write(json.dumps(event) + "\n")
            self._lines += 1
        except OSError:
            pass  # a full disk must not stop the honeypot

    def clear(self) -> None:
        self.events.clear()
        self._recent.clear()
        self._blocked.clear()
        self.dropped = 0
        self._lines = 0
        self.path.unlink(missing_ok=True)

    # -- recording -------------------------------------------------------------------------

    def record(
        self,
        ip: str,
        kind: str,
        *,
        username: str | bytes | None = None,
        password: str | bytes | None = None,
        detail: str | bytes | None = None,
        client: str | bytes | None = None,
    ) -> dict[str, Any]:
        """Kinds: login, command, request, connect."""
        now = time.time()
        if password is not None and not self.keep_passwords:
            password = HIDDEN
        event: dict[str, Any] = {"n": self._next, "at": round(now, 3), "ip": ip, "kind": kind}
        self._next += 1
        for key, value in (
            ("username", username),
            ("password", password),
            ("detail", detail),
            ("client", client),
        ):
            if (text := clip(value)) is not None:
                event[key] = text
        if self.testing and ip in ("127.0.0.1", "::1"):
            event["test"] = True
        if kind == "login" and self._count_login(ip, now) >= self.alert_after:
            event["brute_force"] = True
            if self.response == "block":
                self._blocked[ip] = now + BLOCK_S
        self.events.append(event)
        self._write(event)
        return event

    def _count_login(self, ip: str, now: float) -> int:
        if ip not in self._recent and len(self._recent) >= MAX_TRACKED_IPS:
            self._recent.pop(next(iter(self._recent)))
        times = self._recent.setdefault(ip, deque(maxlen=1000))
        times.append(now)
        while times and times[0] < now - WINDOW_S:
            times.popleft()
        return len(times)

    def is_blocked(self, ip: str) -> bool:
        until = self._blocked.get(ip)
        if until is None:
            return False
        if until < time.time():
            del self._blocked[ip]
            return False
        return True

    def forgive_local(self) -> None:
        """Forget what a test attack did to this computer's own address."""
        for ip in ("127.0.0.1", "::1"):
            self._recent.pop(ip, None)
            self._blocked.pop(ip, None)

    # -- reading ---------------------------------------------------------------------------

    def counts(self) -> dict[str, Any]:
        return {
            "events": len(self.events),
            "logins": sum(e["kind"] == "login" for e in self.events),
            "attackers": len({e["ip"] for e in self.events}),
            "brute_force": len({e["ip"] for e in self.events if e.get("brute_force")}),
            "last_at": self.events[-1]["at"] if self.events else None,
        }

    def stats(self) -> dict[str, Any]:
        def top(key: str) -> list[dict[str, Any]]:
            found = Counter(e[key] for e in self.events if e.get(key) and e["kind"] == "login")
            return [{"value": v, "count": n} for v, n in found.most_common(8)]

        attackers: dict[str, dict[str, Any]] = {}
        for e in self.events:
            row = attackers.setdefault(
                e["ip"], {"ip": e["ip"], "events": 0, "first_at": e["at"], "brute_force": False}
            )
            row["events"] += 1
            row["last_at"] = e["at"]
            row["brute_force"] = row["brute_force"] or bool(e.get("brute_force"))
            row["blocked"] = self.is_blocked(e["ip"])
        return {
            "top_usernames": top("username"),
            "top_passwords": top("password") if self.keep_passwords else [],
            "attackers": sorted(attackers.values(), key=lambda r: -r["events"])[:20],
            "refused": self.dropped,
        }

    def latest(self, limit: int = 100) -> list[dict[str, Any]]:
        return list(self.events)[-limit:][::-1]
