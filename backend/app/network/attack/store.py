"""Local attack runs: the running one in memory, finished ones as JSON under <data>/attacks/."""

from __future__ import annotations

import asyncio
import json
import os
import re
import secrets
import time
from pathlib import Path
from typing import Any

from app.network.attack.engine import AttackRun, run_attack
from app.network.attack.target import Target

KEEP = 40
_ID = re.compile(r"^[a-z0-9]{6,40}$")


class AttackStore:
    def __init__(self, data_dir: Path) -> None:
        self.dir = data_dir / "attacks"
        self.live: dict[str, AttackRun] = {}
        self.tasks: dict[str, asyncio.Task] = {}

    def busy(self) -> AttackRun | None:
        return next((r for r in self.live.values() if r.status == "running"), None)

    def start(self, target: Target, **kwargs: Any) -> AttackRun:
        run_id = time.strftime("%Y%m%d%H%M%S").lower() + secrets.token_hex(3)
        run = AttackRun(id=run_id, target=target.display, started_at=time.time())
        self.live[run_id] = run

        async def go() -> None:
            try:
                await run_attack(run, target, **kwargs)
            except asyncio.CancelledError:
                run.status = "cancelled"
                run.finished_at = time.time()
            except Exception as exc:  # noqa: BLE001 - a crash must end the run, not hang it
                run.status = "failed"
                run.error = f"The attack stopped because of an error: {type(exc).__name__}"
                run.finished_at = time.time()
            finally:
                self._save(run)

        self.tasks[run_id] = asyncio.create_task(go())
        return run

    def _path(self, run_id: str) -> Path | None:
        return self.dir / f"{run_id}.json" if _ID.match(run_id) else None

    def _save(self, run: AttackRun) -> None:
        try:
            self.dir.mkdir(parents=True, exist_ok=True)
            path = self._path(run.id)
            if path is None:
                return
            tmp = path.with_suffix(".tmp")
            tmp.write_text(json.dumps(run.to_json()), encoding="utf-8")
            os.replace(tmp, path)
            files = sorted(self.dir.glob("*.json"), key=lambda p: p.name, reverse=True)
            for old in files[KEEP:]:
                old.unlink(missing_ok=True)
        except OSError:
            pass

    def get(self, run_id: str) -> dict[str, Any] | None:
        if run_id in self.live:
            return self.live[run_id].to_json()
        path = self._path(run_id)
        if path is None or not path.exists():
            return None
        try:
            return json.loads(path.read_text("utf-8"))
        except (OSError, ValueError):
            return None

    def previous(self, run_id: str, target: str) -> dict[str, Any] | None:
        """The newest finished attack on the same target before [run_id] (ids sort by time)."""
        for row in self.list():
            if (
                row.get("id", "") < run_id
                and row.get("target") == target
                and row.get("status") == "done"
            ):
                return self.get(row["id"])
        return None

    def list(self) -> list[dict[str, Any]]:
        out: dict[str, dict[str, Any]] = {}
        if self.dir.exists():
            for path in sorted(self.dir.glob("*.json"), key=lambda p: p.name, reverse=True)[:KEEP]:
                try:
                    doc = json.loads(path.read_text("utf-8"))
                except (OSError, ValueError):
                    continue
                doc.pop("findings", None)
                doc.pop("pages", None)
                doc.pop("endpoints", None)
                out[doc.get("id", path.stem)] = doc
        for run in self.live.values():
            out[run.id] = run.summary()
        return sorted(out.values(), key=lambda d: d.get("started_at") or 0, reverse=True)

    def cancel(self, run_id: str) -> bool:
        task = self.tasks.get(run_id)
        if task is None or task.done():
            return False
        task.cancel()
        return True

    def delete(self, run_id: str) -> bool:
        self.cancel(run_id)
        removed = self.live.pop(run_id, None) is not None
        path = self._path(run_id)
        if path is not None and path.exists():
            path.unlink(missing_ok=True)
            removed = True
        return removed
