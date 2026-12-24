"""Archive kind detection: magic bytes first (explicit signatures, then puremagic), extension last.

The browser-supplied content type is never consulted.
"""

from pathlib import Path
from typing import Literal

import puremagic

Kind = Literal["zip", "tgz", "tar", "single"]

SINGLE_FILE_EXTS = {
    ".py",
    ".js",
    ".ts",
    ".tsx",
    ".jsx",
    ".php",
    ".rb",
    ".go",
    ".java",
    ".dart",
    ".yml",
    ".yaml",
    ".json",
    ".env",
    ".toml",
    ".ini",
    ".cfg",
    ".html",
    ".svg",
    ".txt",
    ".md",
    ".sql",
    ".sh",
    ".ps1",
    ".cmd",
    ".dockerfile",
}
ARCHIVE_EXTS = {".zip", ".tar", ".tar.gz", ".tgz", ".gz"}
HEAD_BYTES = 8192
ZIP_MAGIC = b"PK\x03\x04"
GZIP_MAGIC = b"\x1f\x8b"
TAR_MAGIC = b"ustar"
TAR_MAGIC_OFFSET = 257
ARCHIVE_HINT = "Upload a .zip, .tar.gz/.tgz or .tar archive, or one source file such as app.py"


class UnsupportedType(Exception):
    def __init__(self, message: str, hint: str = "") -> None:
        super().__init__(message)
        self.message = message
        self.hint = hint


def _magic_kind(head: bytes) -> Kind | None:
    if head.startswith(ZIP_MAGIC):
        return "zip"
    if head.startswith(GZIP_MAGIC):
        return "tgz"
    end = TAR_MAGIC_OFFSET + len(TAR_MAGIC)
    if len(head) >= end and head[TAR_MAGIC_OFFSET:end] == TAR_MAGIC:
        return "tar"
    return None


def _puremagic_kind(head: bytes) -> Kind | None:
    try:
        matches = puremagic.magic_string(head)
    except (puremagic.PureError, ValueError):
        return None
    for match in matches:
        mime = (match.mime_type or "").lower()
        ext = (match.extension or "").lower()
        if mime in {"application/zip", "application/x-zip-compressed"} or ext == ".zip":
            return "zip"
        if mime in {"application/gzip", "application/x-gzip"} or ext in {".gz", ".tgz"}:
            return "tgz"
        if mime == "application/x-tar" or ext == ".tar":
            return "tar"
    return None


def _extension(filename: str) -> str:
    lower = filename.lower()
    if lower.endswith(".tar.gz"):
        return ".tar.gz"
    if lower == "dockerfile" or lower.endswith(".dockerfile"):
        return ".dockerfile"
    if lower.startswith(".env"):
        return ".env"
    return Path(lower).suffix


def detect_kind(path: Path, filename: str) -> Kind:
    with path.open("rb") as fh:
        head = fh.read(HEAD_BYTES)
    if not head:
        raise UnsupportedType("The uploaded file is empty", ARCHIVE_HINT)
    kind = _magic_kind(head) or _puremagic_kind(head)
    if kind is not None:
        return kind
    ext = _extension(filename)
    if ext in ARCHIVE_EXTS:
        raise UnsupportedType(
            f"'{filename}' has an archive extension but its bytes are not a zip or tar archive",
            "Re-create the archive (right-click the folder, Compress or Send to zip) and upload it",
        )
    if ext in SINGLE_FILE_EXTS:
        if b"\x00" in head:
            raise UnsupportedType(
                f"'{filename}' looks like a binary file, not source code",
                "Only text source files can be scanned on their own; zip the project instead",
            )
        return "single"
    raise UnsupportedType(f"Unsupported file type: '{filename}'", ARCHIVE_HINT)
