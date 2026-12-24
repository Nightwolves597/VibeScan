import hashlib
import io
from pathlib import Path

import pytest
from fastapi import UploadFile

from app.intake.receive import CHUNK_BYTES, UploadTooLarge, save_upload_stream

MiB = 1024 * 1024


def _upload(data: bytes, filename: str = "proj.zip", *, known_size: bool = True) -> UploadFile:
    size = len(data) if known_size else None
    return UploadFile(file=io.BytesIO(data), filename=filename, size=size)


class _CountingUpload(UploadFile):
    """UploadFile that counts read calls and can fail on a chosen call."""

    def __init__(self, data: bytes, *, size: int | None = None, fail_on_read: int = 0) -> None:
        super().__init__(file=io.BytesIO(data), filename="proj.zip", size=size)
        self.reads = 0
        self.fail_on_read = fail_on_read

    async def read(self, size: int = -1) -> bytes:
        self.reads += 1
        if self.reads == self.fail_on_read:
            raise OSError("simulated read failure")
        return await super().read(size)


class _FailingFile:
    """Wraps the real handle; fails on write and/or close."""

    def __init__(self, fh, *, fail_write: bool = False, fail_close: bool = False) -> None:
        self._fh = fh
        self._fail_write = fail_write
        self._fail_close = fail_close

    def write(self, chunk: bytes) -> int:
        if self._fail_write:
            raise OSError("simulated write failure")
        return self._fh.write(chunk)

    def close(self) -> None:
        self._fh.close()
        if self._fail_close:
            raise OSError("simulated flush failure on close")

    def __enter__(self):
        return self

    def __exit__(self, *exc) -> None:
        self.close()


def _patch_open(monkeypatch, **kwargs) -> None:
    real_open = Path.open

    def fake_open(self, mode="r", *args, **kw):
        fh = real_open(self, mode, *args, **kw)
        return _FailingFile(fh, **kwargs) if mode == "xb" else fh

    monkeypatch.setattr(Path, "open", fake_open)


async def test_writes_bytes_and_returns_size_and_sha256(tmp_path):
    data = bytes(range(256)) * 5000  # 1,280,000 bytes: spans two 1 MiB chunks
    assert len(data) > CHUNK_BYTES
    dest = tmp_path / "u.part"
    size, digest = await save_upload_stream(_upload(data), dest, max_bytes=10 * 1024 * 1024)
    assert size == len(data)
    assert digest == hashlib.sha256(data).hexdigest()
    assert dest.read_bytes() == data


async def test_exactly_max_bytes_is_allowed(tmp_path):
    size, _ = await save_upload_stream(_upload(b"a" * 4096), tmp_path / "u.part", max_bytes=4096)
    assert size == 4096


async def test_over_max_with_known_size_raises_before_writing(tmp_path):
    dest = tmp_path / "u.part"
    with pytest.raises(UploadTooLarge) as exc:
        await save_upload_stream(_upload(b"a" * 4097), dest, max_bytes=4096)
    assert not dest.exists()
    assert exc.value.max_bytes == 4096
    assert exc.value.seen_bytes == 4097


async def test_over_max_with_unknown_size_raises_and_removes_dest(tmp_path):
    dest = tmp_path / "u.part"
    with pytest.raises(UploadTooLarge) as exc:
        await save_upload_stream(_upload(b"b" * 3000, known_size=False), dest, max_bytes=1000)
    assert not dest.exists()
    assert exc.value.seen_bytes > 1000


async def test_empty_upload_writes_empty_file(tmp_path):
    dest = tmp_path / "u.part"
    size, digest = await save_upload_stream(_upload(b""), dest, max_bytes=10)
    assert size == 0
    assert digest == hashlib.sha256(b"").hexdigest()
    assert dest.exists() and dest.stat().st_size == 0


async def test_dest_is_never_overwritten(tmp_path):
    dest = tmp_path / "u.part"
    dest.write_bytes(b"old")
    with pytest.raises(FileExistsError):
        await save_upload_stream(_upload(b"new"), dest, max_bytes=10)
    assert dest.read_bytes() == b"old"


async def test_missing_parent_directory_is_created(tmp_path):
    dest = tmp_path / "uploads" / "deep" / "u.part"
    size, _ = await save_upload_stream(_upload(b"zip?"), dest, max_bytes=10)
    assert size == 4 and dest.read_bytes() == b"zip?"


async def test_read_error_mid_stream_removes_dest(tmp_path):
    dest = tmp_path / "u.part"
    upload = _CountingUpload(b"x" * 100, fail_on_read=2)
    with pytest.raises(OSError, match="simulated read failure"):
        await save_upload_stream(upload, dest, max_bytes=1000)
    assert upload.reads == 2
    assert not dest.exists()


async def test_write_error_removes_dest(tmp_path, monkeypatch):
    _patch_open(monkeypatch, fail_write=True)
    dest = tmp_path / "u.part"
    with pytest.raises(OSError, match="simulated write failure"):
        await save_upload_stream(_upload(b"x" * 100), dest, max_bytes=1000)
    assert not dest.exists()


async def test_flush_error_on_close_removes_dest(tmp_path, monkeypatch):
    _patch_open(monkeypatch, fail_close=True)
    dest = tmp_path / "u.part"
    with pytest.raises(OSError, match="simulated flush failure on close"):
        await save_upload_stream(_upload(b"x" * 100), dest, max_bytes=1000)
    assert not dest.exists()


async def test_declared_size_lie_is_caught_by_stream_cap(tmp_path):
    dest = tmp_path / "u.part"
    upload = UploadFile(file=io.BytesIO(b"y" * 5000), filename="proj.zip", size=10)
    with pytest.raises(UploadTooLarge) as exc:
        await save_upload_stream(upload, dest, max_bytes=4000)
    assert exc.value.seen_bytes > 4000
    assert not dest.exists()


async def test_overflow_on_later_chunk_writes_partial_then_removes_dest(tmp_path):
    dest = tmp_path / "u.part"
    upload = _CountingUpload(b"z" * (3 * MiB))
    with pytest.raises(UploadTooLarge) as exc:
        await save_upload_stream(upload, dest, max_bytes=int(1.5 * MiB))
    assert upload.reads == 2  # first 1 MiB chunk was accepted and written before the overflow
    assert exc.value.seen_bytes == 2 * MiB
    assert not dest.exists()
