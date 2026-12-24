"""Pre-walk: inspect an archive listing without extracting and decide skip/reject per entry.

Rejections (`UploadRejected`, see `REJECT_MESSAGES`) stop the whole upload. Skips drop one entry
(or, for `skipped_dir:<name>`, one directory) and are reported to the user with these hints:

* `skipped_dir:<name>`: build/dependency folder (node_modules, .git, dist, ...); not scanned.
  Checked right after the escape check, so nothing inside such a folder can reject the upload.
* `skipped_suffix`: minified or generated file (.min.js, .map, .d.ts); not scanned.
* `nested_archive`: an archive inside the archive; unzip it and upload its contents instead.
* `symlink_or_special`: link, device, FIFO or sparse file; never extracted.
* `control_char`: the name contains a control character; rename the file.
* `invalid_encoding`: the name is not valid UTF-8 (typically a tar made on a non-UTF-8 system);
  rename the file or re-create the archive with UTF-8 names. Shown with U+FFFD for bad bytes.
* `windows_reserved`: a Windows device name (CON, NUL, COM1, CONIN$, ...); rename the file.
* `windows_illegal_char`: the name contains one of < > " | ? *, which Windows cannot store;
  rename the file.
* `skipped_colon`: the name contains ':' (a Windows alternate data stream); rename the file.
* `trailing_dot_space`: a name ending in '.' or ' ' cannot exist on Windows; rename the file.
* `component_too_long` / `path_too_long`: a name part over 255 characters, or a path over the
  configured budget (shorter on Windows); shorten the path.
* `file_too_large` / `ratio_too_high`: file over the per-file limit, or implausibly compressed.
* `casefold_collision` / `path_conflict`: names that differ only by case, or a file that is also
  a folder; the first one wins.
"""

import ntpath
import os
import re
import struct
import tarfile
import zipfile
from collections.abc import Callable
from dataclasses import dataclass, field
from pathlib import Path
from typing import BinaryIO

from app.intake.limits import Limits
from app.intake.sniff import Kind
from app.intake.tario import STREAM_CAP_FACTOR, open_tar

SKIP_DIR_NAMES = {
    "node_modules",
    ".git",
    ".venv",
    "venv",
    "site-packages",
    "dist",
    "build",
    ".next",
    ".nuxt",
    ".svelte-kit",
    "coverage",
    "__pycache__",
    ".dart_tool",
    "Pods",
    "target",
    "bin",
    "obj",
}
SKIP_FILE_SUFFIXES = (".min.js", ".map", ".d.ts")
NESTED_ARCHIVE_SUFFIXES = (
    ".zip",
    ".tar",
    ".tar.gz",
    ".tgz",
    ".tar.bz2",
    ".jar",
    ".whl",
    ".7z",
    ".rar",
)
WINDOWS_RESERVED = (
    {"CON", "PRN", "AUX", "NUL"}
    | {f"COM{i}" for i in range(1, 10)}
    | {f"LPT{i}" for i in range(1, 10)}
)
WINDOWS_RESERVED_EXTRA = {"CONIN$", "CONOUT$"}
_WINDOWS_SUPERSCRIPT_RE = re.compile(r"(?:COM|LPT)[\u00b9\u00b2\u00b3]")
WINDOWS_ILLEGAL_CHARS = frozenset('<>"|?*')
MAX_COMPONENT_CHARS = 255
MAX_SKIPPED_REPORTED = 1000
HEADER_CAP_FACTOR = 10  # tar/zip headers examined per allowed entry (skips and dirs included)

REJECT_MESSAGES: dict[str, tuple[str, str]] = {
    "path_escape": (
        "An entry in the archive points outside the project folder",
        "Re-create the archive from inside the project folder, without absolute paths or '..'",
    ),
    "too_deep": (
        "The archive nests folders deeper than allowed",
        "Folders nested more than 32 levels deep are not supported; flatten the project",
    ),
    "encrypted": (
        "The zip is password-protected",
        "Remove the password and upload again; VibeScan never asks for passwords",
    ),
    "too_many_files": (
        "The archive has too many files",
        "Remove node_modules, build output and virtual environments before zipping",
    ),
    "too_large_uncompressed": (
        "The archive would be too large once extracted",
        "Remove large data files, media and build output, then zip again",
    ),
    "unreadable_archive": (
        "The archive is corrupt, truncated or not really a zip/tar",
        "Re-create the archive and upload it again",
    ),
    "no_files": (
        "The archive contains no files VibeScan can scan",
        "Make sure source files are included; node_modules, dist, build and minified files are "
        "skipped automatically",
    ),
}

_DRIVE_RE = re.compile(r"^[A-Za-z]:")
_CONTROL_RE = re.compile(r"[\x00-\x1f\x7f]")


@dataclass
class Entry:
    name: str
    size: int
    compressed: int
    is_dir: bool


@dataclass
class Skipped:
    name: str
    reason: str


@dataclass
class PrewalkResult:
    entries: list[Entry] = field(default_factory=list)
    skipped: list[Skipped] = field(default_factory=list)
    declared_bytes: int = 0
    entry_count: int = 0
    nested_archives: list[str] = field(default_factory=list)  # capped at MAX_SKIPPED_REPORTED
    nested_archive_count: int = 0  # true total, including names beyond the cap


class UploadRejected(Exception):
    code: str = "archive_rejected"

    def __init__(self, reason: str, message: str | None = None, hint: str | None = None) -> None:
        default_message, default_hint = REJECT_MESSAGES.get(
            reason, (f"Archive rejected: {reason}", "")
        )
        self.reason = reason
        self.message = message if message is not None else default_message
        self.hint = hint if hint is not None else default_hint
        super().__init__(self.message)


def _printable(name: str) -> str:
    """Name safe to store and serialise: lone surrogates (invalid UTF-8) become U+FFFD."""
    try:
        raw = name.encode("utf-8", "surrogateescape")
    except UnicodeEncodeError:  # a surrogate outside U+DC80..U+DCFF: not produced by tarfile
        raw = name.encode("utf-8", "replace")
    return raw.decode("utf-8", "replace")


def _is_windows_reserved(component: str) -> bool:
    """Reserved Windows device name on any platform: CON, COM1..9, COM\u00b9, CONIN$, NUL.txt ..."""
    stem = component.split(".", 1)[0].rstrip(" ").upper()
    if stem in WINDOWS_RESERVED or stem in WINDOWS_RESERVED_EXTRA:
        return True
    return bool(_WINDOWS_SUPERSCRIPT_RE.fullmatch(stem))


def _ntpath_reserved(component: str) -> bool:
    """CPython's own verdict (3.13+). Broad: it also flags trailing dots/spaces and illegal
    characters, so it only runs after the more specific reasons have had their say."""
    isreserved = getattr(ntpath, "isreserved", None)
    return bool(isreserved and isreserved(component))


def _components(raw: str) -> list[str]:
    return [part for part in raw.replace("\\", "/").split("/") if part not in ("", ".")]


def normalise_name(raw: str) -> str:
    return "/".join(_components(raw))


def _escapes(slashed: str) -> bool:
    """True if a slash-normalised name is absolute, drive-qualified, UNC or contains `..`.

    Judged on the name as written AND on the forms a C-level path API could see after
    dropping control characters or truncating a component at NUL, so `..\\x00` cannot hide.
    """
    variants = (
        slashed,
        _CONTROL_RE.sub("", slashed),
        "/".join(part.split("\x00", 1)[0] for part in slashed.split("/")),
    )
    for variant in variants:
        if variant.startswith("/"):
            return True
        for component in _components(variant):
            if component == ".." or _DRIVE_RE.match(component):
                return True
    return False


def check_name(name: str, limits: Limits) -> str | None:
    """Raise UploadRejected on escapes; return a skip reason or None for an accepted name.

    Order: escapes, then a skipped parent directory (so nothing under `node_modules/` can trigger
    any other rule), then depth, then the per-name rules.
    """
    slashed = name.replace("\\", "/")
    if _escapes(slashed):
        raise UploadRejected("path_escape")
    components = _components(slashed)
    for directory in components[:-1]:  # before every other rule: one skipped directory row
        if directory in SKIP_DIR_NAMES:
            return f"skipped_dir:{directory}"
    if len(components) > limits.max_depth:
        raise UploadRejected("too_deep")
    if not components:
        return None
    try:
        name.encode("utf-8")
    except UnicodeEncodeError:  # tar names with invalid UTF-8 decode to lone surrogates
        return "invalid_encoding"
    normalised = "/".join(components)
    if _CONTROL_RE.search(normalised):
        return "control_char"
    for component in components:
        if _is_windows_reserved(component):
            return "windows_reserved"
        if component.endswith((".", " ")):
            return "trailing_dot_space"
        if ":" in component:
            return "skipped_colon"
        if not WINDOWS_ILLEGAL_CHARS.isdisjoint(component):
            return "windows_illegal_char"
        if _ntpath_reserved(component):
            return "windows_reserved"
        if len(component) > MAX_COMPONENT_CHARS:
            return "component_too_long"
    if len(normalised) > limits.max_path_chars:
        return "path_too_long"
    leaf = components[-1].lower()
    if leaf.endswith(SKIP_FILE_SUFFIXES):
        return "skipped_suffix"
    if leaf.endswith(NESTED_ARCHIVE_SUFFIXES):
        return "nested_archive"
    return None


ZIP_ENCRYPTED_FLAG = 0x1
# Central-directory byte budget per record the post-infolist() count allows. Using the same
# `max_entries * HEADER_CAP_FACTOR` records keeps the pre-ZipFile size check and the count check
# on one scale. 256 bytes is a realistic average (46-byte header + ~100-byte path + extras), so a
# large unpruned node_modules zip still reaches the count cap and is skipped-and-reported rather
# than rejected here. Worst case, a hostile directory just under the cap (51.2 MB at defaults) costs
# one infolist() call: measured ~1.1M records, see the fix report for time and memory.
ZIP_CD_BYTES_PER_RECORD = 256
ZIP_EOCD_SIG = b"PK\x05\x06"
ZIP_EOCD_SIZE = 22
ZIP_MAX_COMMENT = 65535
ZIP64_LOCATOR_SIG = b"PK\x06\x07"
ZIP64_LOCATOR_SIZE = 20
ZIP64_EOCD_SIG = b"PK\x06\x06"
ZIP64_EOCD_SIZE = 56
ZIP_SPECIAL_MODES = {0o120000, 0o020000, 0o060000, 0o010000, 0o140000}


class _Collector:
    """Accept/skip bookkeeping shared by the zip and tar walkers."""

    def __init__(self, limits: Limits) -> None:
        self.limits = limits
        self.result = PrewalkResult()
        self._seen_files: set[str] = set()  # casefolded accepted file names
        self._seen_dirs: set[str] = set()  # casefolded directory prefixes of accepted files
        self._skipped_dirs: set[str] = set()  # "<path>/<dirname>/" already reported

    def consider(
        self,
        raw_name: str,
        *,
        size: int,
        compressed: int,
        is_dir: bool,
        special: bool,
        ratio_check: bool,
    ) -> None:
        reason = check_name(raw_name, self.limits)  # raises UploadRejected on escapes
        name = normalise_name(raw_name)
        if not name or is_dir:
            return
        if reason is not None and reason.startswith("skipped_dir:"):
            self.skip(name, reason)  # collapses into one row per directory, links included
            return
        if special:
            self.skip(name, "symlink_or_special")
            return
        if reason is not None:
            self.skip(name, reason)
            return
        if size > self.limits.max_file_bytes:
            self.skip(name, "file_too_large")
            return
        if ratio_check and size / max(compressed, 1) > self.limits.max_ratio:
            self.skip(name, "ratio_too_high")
            return
        folded = name.casefold()
        parts = folded.split("/")
        prefixes = {"/".join(parts[:i]) for i in range(1, len(parts))}
        if folded in self._seen_files:
            self.skip(name, "casefold_collision")
            return
        if folded in self._seen_dirs or prefixes & self._seen_files:
            self.skip(name, "path_conflict")
            return
        self._seen_files.add(folded)
        self._seen_dirs.update(prefixes)
        self.result.entries.append(Entry(name=name, size=size, compressed=compressed, is_dir=False))
        self.result.entry_count += 1
        self.result.declared_bytes += size
        if self.result.entry_count > self.limits.max_entries:
            raise UploadRejected("too_many_files")
        if self.result.declared_bytes > self.limits.max_declared_bytes:
            raise UploadRejected("too_large_uncompressed")

    def skip(self, name: str, reason: str) -> None:
        name = _printable(name)
        if reason == "nested_archive":
            self.result.nested_archive_count += 1
            if len(self.result.nested_archives) < MAX_SKIPPED_REPORTED:
                self.result.nested_archives.append(name)
        if reason.startswith("skipped_dir:"):
            dirname = reason.split(":", 1)[1]
            parts = name.split("/")
            top = "/".join(parts[: parts.index(dirname) + 1]) + "/"
            if top in self._skipped_dirs:
                return
            if len(self._skipped_dirs) < MAX_SKIPPED_REPORTED:  # bounded: no unbounded growth
                self._skipped_dirs.add(top)
            name = top
        reported = len(self.result.skipped)
        if reported < MAX_SKIPPED_REPORTED:
            self.result.skipped.append(Skipped(name=name, reason=reason))
        elif reported == MAX_SKIPPED_REPORTED:
            self.result.skipped.append(Skipped(name="*", reason="more_skipped"))

    def finish(self) -> PrewalkResult:
        if self.result.entry_count == 0:
            raise UploadRejected("no_files")
        return self.result


def _zip_is_dir(info: zipfile.ZipInfo) -> bool:
    """Directory only by name (trailing separator), matching ZipInfo.is_dir().

    The DOS 0x10 bit and S_IFDIR mode bits are attacker-controlled and would silently exempt an
    entry from every cap, so they are ignored: such an entry runs the normal pipeline (and a
    zero-byte "directory" without a slash is simply an empty regular file).
    """
    return info.filename.endswith(("/", "\\"))


def _zip_special(info: zipfile.ZipInfo) -> bool:
    return ((info.external_attr >> 16) & 0o170000) in ZIP_SPECIAL_MODES


def _eocd_candidates(tail: bytes) -> list[int]:
    """Offsets in `tail` of the EOCD records `ZipFile` could parse, validated against forgery.

    The EOCD's entry-count and size fields are attacker-controlled bytes, so "the last
    `PK\\x05\\x06`" can be a forged one inside the record itself (14 bytes before EOF) or inside
    the comment. Like `zipfile._EndRecData`, the exact no-comment EOCD at -22 is tried first;
    otherwise candidates are scanned backwards and accepted only when their comment-length field
    accounts for every remaining byte (`22 + comment_length == len(tail) - at`). The bare last
    signature (what `ZipFile` itself falls back to for archives with trailing bytes) is kept as a
    last candidate so it can only add to the bound, never hide a size.
    """
    exact = len(tail) - ZIP_EOCD_SIZE
    if exact >= 0 and tail[exact : exact + 4] == ZIP_EOCD_SIG:
        if struct.unpack_from("<H", tail, exact + 20)[0] == 0:
            return [exact]
    found: list[int] = []
    at = tail.rfind(ZIP_EOCD_SIG)
    last = at
    while at >= 0:
        if len(tail) - at >= ZIP_EOCD_SIZE:
            comment_length = struct.unpack_from("<H", tail, at + 20)[0]
            if ZIP_EOCD_SIZE + comment_length == len(tail) - at:
                found.append(at)
        at = tail.rfind(ZIP_EOCD_SIG, 0, at)
    if last >= 0 and len(tail) - last >= ZIP_EOCD_SIZE and last not in found:
        found.append(last)
    return found


def _declared_central_directory_size(
    fh: BinaryIO, file_size: int, tail: bytes, tail_start: int, at: int
) -> int:
    size = struct.unpack_from("<I", tail, at + 12)[0]
    eocd = tail_start + at
    if eocd >= ZIP64_LOCATOR_SIZE:
        fh.seek(eocd - ZIP64_LOCATOR_SIZE)
        locator = fh.read(ZIP64_LOCATOR_SIZE)
        if len(locator) == ZIP64_LOCATOR_SIZE and locator[:4] == ZIP64_LOCATOR_SIG:
            # zipfile assumes the 56-byte zip64 EOCD directly precedes the locator; the
            # locator's own offset field is honoured too, so neither can hide a size.
            candidates = [eocd - ZIP64_LOCATOR_SIZE - ZIP64_EOCD_SIZE]
            candidates.append(struct.unpack_from("<Q", locator, 8)[0])
            for offset in candidates:
                if 0 <= offset <= file_size - ZIP64_EOCD_SIZE:
                    fh.seek(offset)
                    record = fh.read(ZIP64_EOCD_SIZE)
                    if len(record) == ZIP64_EOCD_SIZE and record[:4] == ZIP64_EOCD_SIG:
                        size = max(size, struct.unpack_from("<Q", record, 40)[0])
    return size


def _central_directory_size(archive: Path) -> int:
    """Declared central-directory size read straight from the EOCD (and zip64 EOCD), else 0.

    `ZipFile` reads the whole central directory with one `read(size)` and builds a `ZipInfo` per
    record, so the size must be bounded BEFORE opening it. This mirrors `zipfile._EndRecData`
    over the final 64 KiB + 22 bytes, with the EOCD candidate validated (see `_eocd_candidates`)
    and the zip64 locator that sits immediately before it. Anything that cannot be parsed returns
    0 and is left to `ZipFile`.
    The caller bounds the result by `max_entries * HEADER_CAP_FACTOR * ZIP_CD_BYTES_PER_RECORD`
    (51.2 MB at defaults), so this size check and the post-`infolist()` record count cut off at
    the same scale. Measured worst case, a hostile directory just under that cap (~1.09M minimal
    records): one `infolist()` of ~26 s and ~410 MiB traced / ~750 MiB RSS before the count check
    rejects it; anything over the cap is rejected in under a millisecond.
    """
    try:
        with archive.open("rb") as fh:
            file_size = fh.seek(0, os.SEEK_END)
            window = ZIP_MAX_COMMENT + ZIP_EOCD_SIZE
            tail_start = max(file_size - window, 0)
            fh.seek(tail_start)
            tail = fh.read()
            return max(
                (
                    _declared_central_directory_size(fh, file_size, tail, tail_start, at)
                    for at in _eocd_candidates(tail)
                ),
                default=0,
            )
    except (OSError, struct.error, ValueError, OverflowError):
        return 0


def _max_central_directory_bytes(limits: Limits) -> int:
    return limits.max_entries * HEADER_CAP_FACTOR * ZIP_CD_BYTES_PER_RECORD


def _prewalk_zip(archive: Path, limits: Limits, filename: str | None) -> PrewalkResult:
    collector = _Collector(limits)
    if _central_directory_size(archive) > _max_central_directory_bytes(limits):
        raise UploadRejected("too_many_files")
    try:
        with zipfile.ZipFile(archive) as zf:
            infos = zf.infolist()
    except Exception as exc:  # zipfile also raises NotImplementedError, struct.error, ...
        raise UploadRejected("unreadable_archive") from exc
    if len(infos) > limits.max_entries * HEADER_CAP_FACTOR:
        raise UploadRejected("too_many_files")
    for info in infos:
        if info.flag_bits & ZIP_ENCRYPTED_FLAG:
            raise UploadRejected("encrypted")
        collector.consider(
            info.filename,
            size=info.file_size,
            compressed=info.compress_size,
            is_dir=_zip_is_dir(info),
            special=_zip_special(info),
            ratio_check=True,
        )
    return collector.finish()


def _tar_special(member: tarfile.TarInfo) -> bool:
    """True for anything that is neither a directory nor a plain regular file.

    Only plain regular files (typeflag `0`/NUL) are candidates, a strict subset of `isreg()`.
    Unknown typeflags (e.g. b"Z"), contiguous files (b"7") and sparse members
    (GNU `S`, pax GNU.sparse.*; their stored size does not reflect the expanded size) are skipped
    as `symlink_or_special`, so the extractor never has to expand or interpret them.
    """
    if member.isdir():
        return False
    return member.type not in (tarfile.REGTYPE, tarfile.AREGTYPE) or member.issparse()


def _prewalk_tar(
    archive: Path,
    limits: Limits,
    filename: str | None,  # unused: uniform walker signature, tar names come from the members
) -> PrewalkResult:
    collector = _Collector(limits)
    max_headers = limits.max_entries * HEADER_CAP_FACTOR
    headers_seen = 0
    try:
        # Members are only listed, lazily; extract()/extractfile() are never called.
        with open_tar(archive) as tf:
            for member in tf:
                if tf.offset > limits.max_declared_bytes * STREAM_CAP_FACTOR:
                    raise UploadRejected("too_large_uncompressed")
                headers_seen += 1
                if headers_seen > max_headers:  # skipped/dir headers are not counted as entries
                    raise UploadRejected("too_many_files")
                collector.consider(
                    member.name,
                    size=member.size,
                    compressed=member.size,
                    is_dir=member.isdir(),
                    special=_tar_special(member),
                    ratio_check=False,
                )
                tf.members.clear()  # tarfile retains every TarInfo; do not let that grow
    except UploadRejected:
        raise
    except Exception as exc:  # tarfile/gzip/zlib/lzma raise many unrelated error types
        raise UploadRejected("unreadable_archive") from exc
    return collector.finish()


def _prewalk_single(archive: Path, limits: Limits, filename: str | None) -> PrewalkResult:
    collector = _Collector(limits)
    size = archive.stat().st_size
    collector.consider(
        filename or archive.name,
        size=size,
        compressed=size,
        is_dir=False,
        special=False,
        ratio_check=False,
    )
    if collector.result.entry_count == 0 and any(
        s.reason == "file_too_large" for s in collector.result.skipped
    ):
        limit_mib = limits.max_file_bytes // (1024 * 1024)
        raise UploadRejected(
            "no_files",
            hint=f"The file is over the {limit_mib} MiB per-file limit; upload a smaller one",
        )
    return collector.finish()


_WALKERS: dict[str, Callable[[Path, Limits, str | None], PrewalkResult]] = {
    "zip": _prewalk_zip,
    "tgz": _prewalk_tar,
    "tar": _prewalk_tar,
    "single": _prewalk_single,
}


def prewalk(
    archive: Path, kind: Kind, limits: Limits, *, filename: str | None = None
) -> PrewalkResult:
    """List `archive` without extracting; raise UploadRejected or return accepted entries.

    Extraction contract (zip): duplicate member names are possible, and `ZipFile.getinfo(name)` /
    `open(name)` return the LAST entry with a name while this walk accepts the FIRST. Extraction
    must therefore iterate `infolist()` and extract the first `ZipInfo` whose normalised name is
    in the accepted set, never call `open(name)`.
    """
    try:
        walker = _WALKERS[kind]
    except KeyError:
        raise ValueError(f"no pre-walker registered for kind {kind!r}") from None
    return walker(archive, limits, filename)
