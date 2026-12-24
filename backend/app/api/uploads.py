"""POST /api/uploads: stream the file, sniff its kind, pre-walk it, persist an Upload row."""

import json
import os
import re
from pathlib import Path

from fastapi import APIRouter, UploadFile
from fastapi.concurrency import run_in_threadpool
from sqlalchemy.orm import Session, sessionmaker

from app.api.deps import SessionFactoryDep, SettingsDep
from app.api.schemas import UploadOut
from app.db.models import Upload
from app.errors import ApiError
from app.ids import new_id
from app.intake.limits import limits_from_settings
from app.intake.prewalk import UploadRejected, prewalk
from app.intake.receive import UploadTooLarge, save_upload_stream
from app.intake.sniff import UnsupportedType, detect_kind

router = APIRouter(prefix="/api/uploads", tags=["uploads"])

MAX_DISPLAY_NAME = 200
_BAD_NAME_CHARS = re.compile(r'[\x00-\x1f\x7f<>:"|?*]')
TOO_LARGE_HINT = (
    "Remove node_modules, build output, virtual environments and media files, then zip again"
)


def safe_display_name(filename: str | None) -> str:
    """Basename only, no control or Windows-illegal characters, <= 200 chars, never empty."""
    raw = (filename or "").replace("\\", "/").rsplit("/", 1)[-1]
    cleaned = _BAD_NAME_CHARS.sub("_", raw).rstrip(" .")
    if not cleaned:
        return "upload"
    if len(cleaned) > MAX_DISPLAY_NAME:
        suffix = Path(cleaned).suffix[:16]
        cleaned = cleaned[: MAX_DISPLAY_NAME - len(suffix)] + suffix
    return cleaned


def _insert_upload(session_factory: sessionmaker[Session], row: Upload) -> None:
    with session_factory() as session:
        session.add(row)
        session.commit()


def _unlink_quietly(*paths: Path) -> None:
    for path in paths:
        path.unlink(missing_ok=True)


@router.post("", status_code=201, response_model=UploadOut)
async def create_upload(
    file: UploadFile, settings: SettingsDep, session_factory: SessionFactoryDep
) -> UploadOut:
    upload_id = new_id()
    display_name = safe_display_name(file.filename)
    part = settings.uploads_dir / f"{upload_id}.part"
    final = settings.uploads_dir / f"{upload_id}.upload"
    try:
        size, sha = await save_upload_stream(file, part, settings.max_upload_bytes)
    except UploadTooLarge as exc:
        limit_mb = settings.max_upload_bytes // (1024 * 1024)
        raise ApiError(
            413,
            "upload_too_large",
            f"'{display_name}' is larger than the {limit_mb} MB upload limit",
            TOO_LARGE_HINT,
        ) from exc
    # From here on the stored file exists: whatever happens, only an accepted upload keeps it.
    try:
        try:
            kind = await run_in_threadpool(detect_kind, part, display_name)
        except UnsupportedType as exc:
            raise ApiError(415, "unsupported_type", exc.message, exc.hint) from exc
        limits = limits_from_settings(settings)
        try:
            pre = await run_in_threadpool(prewalk, part, kind, limits, filename=display_name)
        except UploadRejected as exc:
            await run_in_threadpool(_unlink_quietly, part)
            rejected = Upload(
                id=upload_id,
                display_name=display_name,
                size_bytes=size,
                sha256=sha,
                kind=kind,
                status="rejected",
                reject_reason=exc.reason,
                stored_path=None,
            )
            await run_in_threadpool(_insert_upload, session_factory, rejected)
            raise ApiError(422, exc.code, exc.message, exc.hint) from exc
        await run_in_threadpool(os.replace, part, final)
        skipped = [{"name": s.name, "reason": s.reason} for s in pre.skipped]
        accepted = Upload(
            id=upload_id,
            display_name=display_name,
            size_bytes=size,
            sha256=sha,
            kind=kind,
            status="accepted",
            reject_reason=None,
            entry_count=pre.entry_count,
            declared_bytes=pre.declared_bytes,
            skipped_json=json.dumps(skipped),
            stored_path=str(final),
        )
        await run_in_threadpool(_insert_upload, session_factory, accepted)
    except BaseException:
        # 415, 422, a database failure, an unexpected error or a cancelled request: no orphan.
        _unlink_quietly(part, final)
        raise
    return UploadOut.model_validate(
        {
            "upload_id": upload_id,
            "display_name": display_name,
            "size_bytes": size,
            "sha256": sha,
            "kind": kind,
            "entry_count": pre.entry_count,
            "declared_bytes": pre.declared_bytes,
            "skipped": skipped,
            "nested_archives": pre.nested_archives,
        }
    )
