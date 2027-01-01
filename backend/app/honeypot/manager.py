"""The honeypots of one data folder: their settings on disk, starting, stopping, test attacks."""

from __future__ import annotations

import asyncio
import errno
import json
import logging
import os
import re
import secrets
import time
from contextlib import suppress
from pathlib import Path
from typing import Any

from app.honeypot.catalog import BY_ID
from app.honeypot.recorder import Recorder

logger = logging.getLogger("vibescan.honeypot")

MAX_HONEYPOTS = 20
HOSTS = {"local": "127.0.0.1", "network": "0.0.0.0"}  # noqa: S104 - only after a confirmation
_ID = re.compile(r"[a-z0-9]{6,40}")


class HoneypotError(Exception):
    def __init__(self, code: str, message: str, hint: str = "") -> None:
        super().__init__(message)
        self.code = code
        self.message = message
        self.hint = hint


def start_error(exc: Exception, port: int) -> HoneypotError:
    code = getattr(exc, "errno", None)
    winerror = getattr(exc, "winerror", None)
    if code == errno.EADDRINUSE or winerror == 10048:
        return HoneypotError(
            "port_in_use",
            f"Port {port} is already used by another program.",
            "Pick another port, for example one number higher.",
        )
    if code == errno.EACCES or winerror == 10013:
        return HoneypotError(
            "port_not_allowed",
            f"This computer does not let VibeScan use port {port}.",
            "Pick a port above 1024 that nothing else uses.",
        )
    if isinstance(exc, ImportError):
        return HoneypotError(
            "ssh_missing",
            "The SSH part of VibeScan is not installed yet.",
            "Close VibeScan, run setup again, then start this honeypot.",
        )
    return HoneypotError("start_failed", f"The honeypot could not start: {type(exc).__name__}")


class Honeypot:
    def __init__(self, folder: Path, config: dict[str, Any]) -> None:
        self.folder = folder
        self.config = config
        self.listener: Any = None
        self.error: str | None = None
        self.started_at: float | None = None
        self.test: asyncio.Task | None = None
        self.recorder = Recorder(
            folder / f"{config['id']}.jsonl",
            alert_after=config["alert_after"],
            response=config["response"],
            keep_passwords=config["keep_passwords"],
        )

    @property
    def path(self) -> Path:
        return self.folder / f"{self.config['id']}.json"

    def save(self) -> None:
        self.folder.mkdir(parents=True, exist_ok=True)
        tmp = self.path.with_suffix(".tmp")
        tmp.write_text(json.dumps(self.config), encoding="utf-8")
        os.replace(tmp, self.path)

    async def start(self) -> None:
        if self.listener is not None:
            return
        port = self.config["port"]
        try:
            if self.config["type"] == "ssh":
                from app.honeypot.ssh import SshListener  # needs asyncssh; the others do not

                listener: Any = SshListener(self.config["options"], self.recorder, self.folder)
            else:
                from app.honeypot.listeners import TcpListener

                listener = TcpListener(self.config["type"], self.config["options"], self.recorder)
            await listener.start(HOSTS[self.config["exposure"]], port)
        except Exception as exc:  # noqa: BLE001 - told to the user, never a crash
            error = start_error(exc, port)
            self.error = error.message
            logger.warning("Honeypot on port %s did not start: %r", port, exc)
            raise error from exc
        self.listener = listener
        self.error = None
        self.started_at = time.time()

    async def stop(self) -> None:
        if self.test is not None:
            self.test.cancel()
            with suppress(asyncio.CancelledError):
                await self.test
        listener, self.listener, self.started_at = self.listener, None, None
        if listener is not None:
            await listener.stop()

    def start_test(self) -> None:
        if self.listener is None:
            raise HoneypotError("not_running", "Start the honeypot first.")
        if self.test is not None and not self.test.done():
            raise HoneypotError("test_running", "A test attack is already running.")

        async def go() -> None:
            from app.honeypot.testattack import attack

            self.recorder.testing = True
            try:
                async with asyncio.timeout(90):
                    await attack(self.config, tries=min(self.config["alert_after"] + 1, 12))
            except Exception as exc:  # noqa: BLE001 - a refused try is a normal end of a test
                logger.info("Test attack ended: %r", exc)
            finally:
                await asyncio.sleep(0.2)  # let the listener record the last try
                self.recorder.testing = False
                self.recorder.forgive_local()

        self.test = asyncio.create_task(go())

    def summary(self) -> dict[str, Any]:
        return {
            **self.config,
            "type_label": BY_ID[self.config["type"]].label,
            "running": self.listener is not None,
            "testing": self.test is not None and not self.test.done(),
            "error": self.error,
            "started_at": self.started_at,
            "counts": self.recorder.counts(),
        }


class HoneypotManager:
    def __init__(self, data_dir: Path) -> None:
        self.folder = data_dir / "honeypots"
        self.items: dict[str, Honeypot] = {}
        self._load()

    def _load(self) -> None:
        for path in sorted(self.folder.glob("*.json")):
            try:
                config = json.loads(path.read_text("utf-8"))
                if config["type"] in BY_ID and _ID.fullmatch(config["id"]):
                    self.items[config["id"]] = Honeypot(self.folder, config)
            except (OSError, ValueError, KeyError, TypeError) as exc:
                logger.warning("Skipped a damaged honeypot file %s: %r", path.name, exc)

    async def start_automatic(self) -> None:
        for pot in self.items.values():
            if pot.config.get("autostart"):
                with suppress(HoneypotError):  # shown on its row; the app still opens
                    await pot.start()

    async def stop_all(self) -> None:
        for pot in self.items.values():
            await pot.stop()

    async def create(self, config: dict[str, Any]) -> Honeypot:
        if len(self.items) >= MAX_HONEYPOTS:
            raise HoneypotError(
                "too_many", f"You already have {MAX_HONEYPOTS} honeypots.", "Delete one first."
            )
        if any(p.config["port"] == config["port"] for p in self.items.values()):
            raise HoneypotError(
                "port_in_use",
                f"Another honeypot already uses port {config['port']}.",
                "Pick another port, for example one number higher.",
            )
        pot_id = time.strftime("%Y%m%d%H%M%S") + secrets.token_hex(3)
        pot = Honeypot(self.folder, {"id": pot_id, "created_at": time.time(), **config})
        self.items[pot_id] = pot  # holds the port while it starts
        try:
            await pot.start()
            pot.save()
        except (HoneypotError, OSError):
            del self.items[pot_id]
            await pot.stop()
            raise
        return pot

    async def delete(self, pot_id: str) -> None:
        pot = self.items.pop(pot_id)
        await pot.stop()
        pot.recorder.clear()
        pot.path.unlink(missing_ok=True)
