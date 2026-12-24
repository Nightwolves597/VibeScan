"""Stream an UploadFile to disk with a hard byte cap and a running sha256."""

import asyncio
import hashlib
from pathlib import Path

from fastapi import UploadFile

CHUNK_BYTES = 1024 * 1024


class UploadTooLarge(Exception):
    def __init__(self, max_bytes: int, seen_bytes: int) -> None:
        super().__init__(f"upload exceeds {max_bytes} bytes")
        self.max_bytes = max_bytes
        self.seen_bytes = seen_bytes


async def save_upload_stream(upload: UploadFile, dest: Path, max_bytes: int) -> tuple[int, str]:
    """Write `upload` to `dest` (exclusive create) and return (size, sha256 hex).

    Raises UploadTooLarge when more than `max_bytes` arrive. Any failure, including an error
    while closing the file, removes `dest` before re-raising. Returns only after a clean close.
    """
    if upload.size is not None and upload.size > max_bytes:
        raise UploadTooLarge(max_bytes, upload.size)
    dest.parent.mkdir(parents=True, exist_ok=True)
    # Outside the guard: on FileExistsError we must not unlink a file we did not create.
    fh = dest.open("xb")
    digest = hashlib.sha256()
    total = 0
    try:
        with fh:
            while chunk := await upload.read(CHUNK_BYTES):
                total += len(chunk)
                if total > max_bytes:
                    raise UploadTooLarge(max_bytes, total)
                digest.update(chunk)
                await asyncio.to_thread(fh.write, chunk)
    except BaseException:
        dest.unlink(missing_ok=True)
        raise
    return total, digest.hexdigest()
