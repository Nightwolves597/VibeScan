"""Safe extraction: only pre-walk-accepted entries, streamed in 64 KiB chunks, real bytes counted.

Never calls extractall()/extract(); never follows or creates links; every file is created with
O_EXCL and mode 0o600 (the caller applies make_readonly afterwards). Destination paths are built
only from the pre-walk's normalised names and re-checked lexically against `dest_src`.

Failure contract: on BombDetected, UploadRejected or any other error, a partially written file may
remain under `dest_src`. Nothing here cleans up; the caller (the intake pipeline) must delete the
whole workspace with `remove_tree`.
"""

import errno
import lzma
import os
import sys
import tarfile
import zipfile
import zlib
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path
from typing import Protocol

from app.intake.limits import Limits
from app.intake.prewalk import (
    Entry,
    PrewalkResult,
    UploadRejected,
    _tar_special,
    _zip_is_dir,
    _zip_special,
    normalise_name,
)
from app.intake.sniff import Kind
from app.intake.tario import STREAM_CAP_FACTOR, open_tar
from app.intake.workspace import fs_path

CHUNK = 64 * 1024
_O_BINARY = getattr(os, "O_BINARY", 0)
_ON_WINDOWS = sys.platform == "win32"
_WINERRORS_BAD_NAME_LENGTH = frozenset({123, 206})  # ERROR_INVALID_NAME, ERROR_FILENAME_EXCED_RANGE


# Everything an archive reader may raise on corrupt, truncated or lying data.
_READ_ERRORS = (
    zipfile.BadZipFile,
    tarfile.TarError,
    zlib.error,
    EOFError,
    lzma.LZMAError,
    OSError,
)


class _Reader(Protocol):
    def read(self, n: int = -1, /) -> bytes: ...


@dataclass
class ExtractStats:
    files_written: int
    bytes_written: int
    files_skipped: int = 0  # accepted entries whose name the filesystem refused (ENAMETOOLONG)


class BombDetected(Exception):
    def __init__(self, message: str = "archive looks like a decompression bomb") -> None:
        super().__init__(message)
        self.message = message


def _name_too_long(exc: OSError) -> bool:
    """The filesystem refused the name's length. Windows reports an over-long component as
    EINVAL / winerror 123 (invalid name) or 206 (filename exceeds range), not ENAMETOOLONG."""
    if exc.errno == errno.ENAMETOOLONG:
        return True
    if getattr(exc, "winerror", None) in _WINERRORS_BAD_NAME_LENGTH:
        return True
    return _ON_WINDOWS and exc.errno == errno.EINVAL


class _Writer:
    def __init__(self, dest_src: Path, limits: Limits) -> None:
        self.dest_src = dest_src
        self.limits = limits
        self.files_written = 0
        self.files_skipped = 0
        self.bytes_written = 0
        self._base = os.path.abspath(dest_src)
        self._verified_dirs: set[str] = {self._base}

    def target_for(self, name: str) -> Path:
        """Lexical destination for a normalised name; UploadRejected("path_escape") if outside."""
        try:
            name.encode("utf-8")
        except UnicodeEncodeError as exc:  # the pre-walk skips these; never write one
            raise BombDetected("archive member name is not valid UTF-8") from exc
        target = os.path.normpath(Path(self._base).joinpath(*name.split("/")))
        try:
            inside = os.path.commonpath([self._base, target]) == self._base
        except ValueError:  # different drives (Windows)
            inside = False
        if not inside or target == self._base:
            raise UploadRejected("path_escape")
        return Path(target)

    def _ensure_dir(self, directory: str) -> None:
        """Create `directory` below dest_src one level at a time; never traverse a link or file."""
        if directory in self._verified_dirs:
            return
        self._ensure_dir(os.path.dirname(directory))
        try:
            os.mkdir(fs_path(directory), 0o700)
        except FileExistsError:
            pass
        mode = os.lstat(fs_path(directory)).st_mode
        if (mode & 0o170000) != 0o040000:  # symlink, file or anything but a real directory
            raise BombDetected("archive path collides with an existing file or link")
        self._verified_dirs.add(directory)

    @staticmethod
    def _read(reader: _Reader) -> bytes:
        """Read one chunk; any read-side failure is a corrupt or lying archive stream."""
        try:
            return reader.read(CHUNK)
        except _READ_ERRORS as exc:
            raise BombDetected("archive data is corrupt or does not match its headers") from exc

    def write_stream(self, name: str, declared: int, reader: _Reader) -> None:
        target = self.target_for(name)
        try:
            self._ensure_dir(os.path.dirname(target))
            fd = os.open(fs_path(target), os.O_WRONLY | os.O_CREAT | os.O_EXCL | _O_BINARY, 0o600)
        except FileExistsError as exc:
            raise BombDetected("archive path collides with an existing file") from exc
        except NotADirectoryError as exc:
            raise BombDetected("archive path collides with an existing file") from exc
        except OSError as exc:
            if _name_too_long(exc):
                self.files_skipped += 1
                return
            raise
        written = 0
        with os.fdopen(fd, "wb") as out:
            while chunk := self._read(reader):
                written += len(chunk)
                self.bytes_written += len(chunk)
                if (
                    written > declared
                    or written > self.limits.max_file_bytes
                    or self.bytes_written > self.limits.max_declared_bytes
                ):
                    raise BombDetected()
                out.write(chunk)
        self.files_written += 1


def _extract_zip(archive: Path, pre: PrewalkResult, writer: _Writer) -> None:
    # Duplicate names: the walker accepted the FIRST entry that passed its whole predicate, and
    # ZipFile.open(name) would return the LAST. Walk infolist() in order and re-apply that
    # predicate (not a directory, not a special mode, same sizes as the accepted Entry), then open
    # the ZipInfo itself, once per name.
    accepted: dict[str, Entry] = {e.name: e for e in pre.entries if not e.is_dir}
    done: set[str] = set()
    try:
        with zipfile.ZipFile(archive) as zf:
            for info in zf.infolist():
                if _zip_is_dir(info) or _zip_special(info):
                    continue
                name = normalise_name(info.filename)
                entry = accepted.get(name)
                if entry is None or name in done:
                    continue
                if info.file_size != entry.size or info.compress_size != entry.compressed:
                    continue
                done.add(name)
                with zf.open(info) as fh:
                    writer.write_stream(name, info.file_size, fh)
        if len(done) != len(accepted):
            raise BombDetected("accepted entry not found in archive")
    except (zipfile.BadZipFile, zlib.error, EOFError) as exc:
        raise BombDetected("archive data does not match its headers (bad CRC or sizes)") from exc
    except NotImplementedError as exc:  # unsupported compression method
        raise UploadRejected("unreadable_archive") from exc


def _extract_tar(archive: Path, pre: PrewalkResult, writer: _Writer) -> None:
    # Mirror the walker: iterate lazily (dropping retained TarInfo), and act only on the FIRST
    # member that passes the walker's whole predicate (plain regular file, same size as the
    # accepted Entry). Never extract()/extractall(); links, devices and FIFOs are never written.
    accepted: dict[str, Entry] = {e.name: e for e in pre.entries if not e.is_dir}
    done: set[str] = set()
    dest = str(writer.dest_src)
    try:
        tf = open_tar(archive)
    except Exception as exc:  # tarfile/gzip/bz2/lzma raise many unrelated error types
        raise UploadRejected("unreadable_archive") from exc
    with tf:
        members = iter(tf)
        while len(done) < len(accepted):
            try:
                member = next(members, None)
                if member is None:
                    break
                tf.members.clear()  # tarfile retains every TarInfo; do not let that grow
                if tf.offset > writer.limits.max_declared_bytes * STREAM_CAP_FACTOR:
                    raise BombDetected("archive stream is far larger than the declared limit")
                if member.isdir() or _tar_special(member):
                    continue
                name = normalise_name(member.name)
                entry = accepted.get(name)
                if entry is None or name in done or member.size != entry.size:
                    continue
                try:
                    filtered = tarfile.data_filter(member, dest)
                except tarfile.FilterError as exc:
                    raise BombDetected("archive member escapes the destination") from exc
                if normalise_name(filtered.name) != name:
                    raise BombDetected("archive member name changed by the extraction filter")
                fh = tf.extractfile(member)
            except _READ_ERRORS as exc:
                raise BombDetected("archive is corrupt or truncated") from exc
            if fh is None:  # not a regular file after all: never written
                continue
            done.add(name)
            with fh:
                writer.write_stream(name, filtered.size, fh)
    if len(done) != len(accepted):
        raise BombDetected("accepted entry not found in archive")


def _extract_single(archive: Path, pre: PrewalkResult, writer: _Writer) -> None:
    entry = pre.entries[0]
    with archive.open("rb") as fh:
        writer.write_stream(entry.name, entry.size, fh)


_EXTRACTORS: dict[str, Callable[[Path, PrewalkResult, _Writer], None]] = {
    "zip": _extract_zip,
    "tgz": _extract_tar,
    "tar": _extract_tar,
    "single": _extract_single,
}


def extract(
    archive: Path, kind: Kind, pre: PrewalkResult, dest_src: Path, limits: Limits
) -> ExtractStats:
    """Write the accepted entries of `archive` under `dest_src`; raise BombDetected on lies."""
    try:
        extractor = _EXTRACTORS[kind]
    except KeyError:
        raise ValueError(f"no extractor registered for kind {kind!r}") from None
    dest_src.mkdir(parents=True, exist_ok=True)
    writer = _Writer(dest_src, limits)
    extractor(archive, pre, writer)
    return ExtractStats(
        files_written=writer.files_written,
        bytes_written=writer.bytes_written,
        files_skipped=writer.files_skipped,
    )
