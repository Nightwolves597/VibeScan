"""Disk clean-up: guarded workspace/upload removal and the workspace retention sweep (R49).

Every removal is path-guarded: a workspace must sit directly under `settings.ws_dir` and an
upload file under `settings.uploads_dir`; anything else is logged (once per path) and left
alone. Symlinks and Windows junctions are never followed (`remove_tree` unlinks them).

The sweep records first and deletes second: the row is cleared (and the `workspace_swept`
event written) in one transaction, and only then is the directory removed. A removal that
fails leaves an unreferenced directory, which the orphan pass retries an hour later.
"""

import asyncio
import logging
import os
import re
import stat
import threading
import time
from dataclasses import dataclass
from datetime import timedelta
from pathlib import Path

from sqlalchemy import delete, exists, select, update
from sqlalchemy.orm import Session, sessionmaker

from app.config import Settings
from app.db.models import CODE_KIND, AiRun, Scan, ScanEvent, Upload, utcnow
from app.db.settings_store import read_settings
from app.intake.workspace import remove_tree

log = logging.getLogger("vibescan.cleanup")

FINISHED = ("done", "failed", "cancelled")
ACTIVE_AI = ("queued", "running")
SWEEP_EVERY_S = 3600.0
ORPHAN_MIN_AGE_S = 3600.0
RETENTION_MIN_HOURS = 1
RETENTION_MAX_HOURS = 720
# The marker the retention sweep leaves on a scan whose code it removed (read by Re-run AI).
SWEPT_EVENT_TYPE = "workspace_swept"
# What the code itself creates: `ids.short_id()` workspaces, `<new_id>.upload|.part` archives.
WORKSPACE_NAME = re.compile(r"[0-9a-f]{8}")
UPLOAD_NAME = re.compile(r"[0-9a-f]{26}\.(?:upload|part)")

_warned_outside: set[str] = set()


def swept_message(hours: int) -> str:
    unit = "hour" if hours == 1 else "hours"
    return f"The scanned code was cleaned up after {hours} {unit}"


def _directly_under(path: Path, root: Path) -> bool:
    """`path` is one entry of `root`; the entry itself is not resolved (it may be a link)."""
    if path.name in ("", ".", ".."):
        return False
    try:
        return path.parent.resolve() == root.resolve()
    except OSError:
        return False


def _warn_outside_once(kind: str, path: Path, owner: str, root: Path) -> None:
    key = f"{kind}:{path}"
    if key in _warned_outside:
        return
    _warned_outside.add(key)
    log.warning("not removing %s %s of %s: outside %s", kind, path, owner, root)


def remove_workspace(ws_dir: Path, scan_id: str, workspace: str | None) -> bool:
    """Remove one scan's workspace if it lies directly under `ws_dir`. True when it is gone."""
    if not workspace:
        return True
    path = Path(workspace)
    if not _directly_under(path, ws_dir):
        _warn_outside_once("workspace", path, scan_id, ws_dir)
        return False
    try:
        remove_tree(path)
    except Exception:  # rows may already be gone: a cleanup failure must not turn into a 500
        log.warning("could not remove workspace %s of scan %s", path, scan_id, exc_info=True)
        return False
    return True


def remove_workspaces(ws_dir: Path, rows: list[tuple[str, str | None]]) -> None:
    for scan_id, workspace in rows:
        remove_workspace(ws_dir, scan_id, workspace)


def _remove_upload_file(uploads_dir: Path, owner: str, stored: str | None) -> None:
    if not stored:
        return
    path = Path(stored)
    if not _directly_under(path, uploads_dir) or path.is_symlink():
        _warn_outside_once("upload file", path, owner, uploads_dir)
        return
    try:
        path.unlink(missing_ok=True)
    except OSError:
        log.warning("could not remove upload file %s", path, exc_info=True)


def remove_unused_uploads(
    sf: sessionmaker[Session], uploads_dir: Path, upload_ids: set[str | None]
) -> None:
    """Delete each upload no scan references any more, with its stored archive (R48/R49).

    One conditional DELETE … RETURNING: an upload a new scan picked up meanwhile stays.
    """
    ids = [i for i in upload_ids if i]
    if not ids:
        return
    with sf() as s:
        files = s.execute(
            delete(Upload)
            .where(Upload.id.in_(ids), ~exists().where(Scan.upload_id == Upload.id))
            .returning(Upload.id, Upload.stored_path)
            .execution_options(synchronize_session=False)
        ).all()
        s.commit()
    for upload_id, stored in files:
        _remove_upload_file(uploads_dir, upload_id, stored)


@dataclass(frozen=True)
class SweepResult:
    expired: int
    orphans: int
    orphan_uploads: int = 0


def retention_hours(sf: sessionmaker[Session], settings: Settings) -> int:
    """The stored setting when it is a plain int in range, else the process default."""
    value = read_settings(sf).get("retention_hours")
    if type(value) is int and RETENTION_MIN_HOURS <= value <= RETENTION_MAX_HOURS:
        return value
    return settings.retention_hours


def _stopped(stop: threading.Event | None) -> bool:
    return stop is not None and stop.is_set()


def _claim(sf: sessionmaker[Session], scan_id: str, workspace: str, hours: int) -> bool:
    """Record the sweep before touching the disk; False when the scan changed meanwhile."""
    with sf() as s:
        cleared = s.execute(
            update(Scan)
            .where(
                Scan.id == scan_id,
                Scan.workspace_path == workspace,
                # Re-run AI reads the code: never pull it from under a queued or running AI job.
                ~exists().where(AiRun.scan_id == scan_id, AiRun.status.in_(ACTIVE_AI)),
            )
            .values(workspace_path=None)
            .execution_options(synchronize_session=False)
        )
        if cleared.rowcount != 1:
            s.rollback()
            return False
        s.add(
            ScanEvent(
                scan_id=scan_id,
                phase="done",
                level="info",
                message=swept_message(hours),
                type=SWEPT_EVENT_TYPE,
            )
        )
        s.commit()
    return True


def _sweep_expired(
    sf: sessionmaker[Session], settings: Settings, hours: int, stop: threading.Event | None
) -> int:
    cutoff = utcnow() - timedelta(hours=hours)
    with sf() as s:
        rows = s.execute(
            select(Scan.id, Scan.workspace_path).where(
                Scan.kind == CODE_KIND,  # non-code scans have no workspace (R65, R101)
                Scan.status.in_(FINISHED),
                Scan.workspace_path.is_not(None),
                Scan.finished_at.is_not(None),
                Scan.finished_at < cutoff,
                ~exists().where(AiRun.scan_id == Scan.id, AiRun.status.in_(ACTIVE_AI)),
            )
        ).all()
    expired = 0
    for scan_id, workspace in rows:
        if _stopped(stop):
            break
        path = Path(workspace)
        if not _directly_under(path, settings.ws_dir):
            _warn_outside_once("workspace", path, scan_id, settings.ws_dir)
            continue
        if not _claim(sf, scan_id, workspace, hours):
            continue
        # A failure leaves an unreferenced directory: the orphan pass retries it later.
        remove_workspace(settings.ws_dir, scan_id, workspace)
        expired += 1
    return expired


def _old_enough(entry: Path, now: float) -> bool:
    try:
        return now - entry.lstat().st_mtime >= ORPHAN_MIN_AGE_S
    except OSError:
        return False


def _lstat_mode(entry: Path) -> int | None:
    """The entry's own mode (a symlink or junction is not followed), None when it is gone.
    `os.lstat` instead of `Path.is_dir(follow_symlinks=False)`, which needs Python 3.13."""
    try:
        return os.lstat(entry).st_mode
    except OSError:
        return None


def _sweep_orphan_workspaces(
    sf: sessionmaker[Session], settings: Settings, now: float, stop: threading.Event | None
) -> int:
    ws_dir = settings.ws_dir
    if not ws_dir.is_dir():
        return 0
    with sf() as s:
        # Read first: a scan that records its workspace after this read is then also among
        # `referenced` below, so no directory can slip between the two reads. Only code scans
        # ever create a workspace: a queued network or email scan must not block the pass (R65).
        extracting = s.scalar(
            select(Scan.id)
            .where(
                Scan.kind == CODE_KIND,
                Scan.status.in_(("queued", "running")),
                Scan.workspace_path.is_(None),
            )
            .limit(1)
        )
        referenced = {
            Path(p).name
            for p in s.scalars(select(Scan.workspace_path).where(Scan.workspace_path.is_not(None)))
        }
    # A queued or running scan creates its workspace before it records the path: while one
    # has not recorded it yet, an unreferenced directory may be its own.
    if extracting is not None:
        return 0
    removed = 0
    for entry in ws_dir.iterdir():
        if _stopped(stop):
            break
        if not WORKSPACE_NAME.fullmatch(entry.name) or entry.name in referenced:
            continue
        mode = _lstat_mode(entry)
        if mode is None or not (stat.S_ISLNK(mode) or stat.S_ISDIR(mode)):
            continue  # a stray file (.DS_Store, desktop.ini): not ours
        if not _old_enough(entry, now):
            continue
        if remove_workspace(ws_dir, "(orphan)", str(entry)):
            removed += 1
    return removed


def _sweep_orphan_uploads(
    sf: sessionmaker[Session], settings: Settings, now: float, stop: threading.Event | None
) -> int:
    uploads_dir = settings.uploads_dir
    if not uploads_dir.is_dir():
        return 0
    with sf() as s:
        referenced = {
            Path(p).name
            for p in s.scalars(select(Upload.stored_path).where(Upload.stored_path.is_not(None)))
        }
    removed = 0
    for entry in uploads_dir.iterdir():
        if _stopped(stop):
            break
        if not UPLOAD_NAME.fullmatch(entry.name) or entry.name in referenced:
            continue
        mode = _lstat_mode(entry)
        if mode is None or not (stat.S_ISLNK(mode) or stat.S_ISREG(mode)):
            continue
        if not _old_enough(entry, now):
            continue  # an upload still being received, or just stored
        try:
            entry.unlink()
        except OSError:
            log.warning("could not remove orphaned upload %s", entry, exc_info=True)
            continue
        removed += 1
    return removed


def sweep(
    sf: sessionmaker[Session],
    settings: Settings,
    *,
    now: float | None = None,
    stop: threading.Event | None = None,
) -> SweepResult:
    """Expired workspaces first, then orphaned workspaces and upload files. `stop` is checked
    before each phase and between entries so a shutdown does not wait for a long sweep."""
    hours = retention_hours(sf, settings)
    at = time.time() if now is None else now
    expired = orphans = uploads = 0
    if not _stopped(stop):
        expired = _sweep_expired(sf, settings, hours, stop)
    if not _stopped(stop):
        orphans = _sweep_orphan_workspaces(sf, settings, at, stop)
    if not _stopped(stop):
        uploads = _sweep_orphan_uploads(sf, settings, at, stop)
    if expired or orphans or uploads:
        log.info(
            "retention sweep removed %d expired and %d orphaned workspace(s), %d upload(s)",
            expired,
            orphans,
            uploads,
        )
    return SweepResult(expired, orphans, uploads)


async def sweep_forever(
    sf: sessionmaker[Session],
    settings: Settings,
    stop: threading.Event,
    every_s: float = SWEEP_EVERY_S,
) -> None:
    """Sweep now, then every `every_s` seconds, until cancelled (set `stop` first)."""
    while not stop.is_set():
        try:
            await asyncio.to_thread(sweep, sf, settings, stop=stop)
        except Exception:
            log.exception("retention sweep failed")
        await asyncio.sleep(every_s)
