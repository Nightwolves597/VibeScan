"""Shared, hardened `tarfile` opener for the pre-walk and the extractor.

Archives are only ever listed or streamed here; nothing is executed. Three guards live here so both
readers apply them identically:

* `BoundedTarInfo` refuses GNU long-name/long-link and PAX extended headers larger than
  `MAX_EXTENDED_HEADER_BYTES`. `tarfile` reads such a header body with a single `read(size)`, so a
  few-hundred-KiB `.tgz` declaring a 512 MiB long name would otherwise cost >1 GiB of memory.
* `open_tar` pins `encoding="utf-8", errors="surrogateescape"`, so member names with invalid UTF-8
  decode deterministically (to lone surrogates, which `check_name` skips as `invalid_encoding`).
"""

import tarfile
from pathlib import Path

MAX_EXTENDED_HEADER_BYTES = 64 * 1024
# tarfile steps past a skipped or too-large member by decompressing all of its data. Readers
# therefore stop once the decompressed stream position (`TarFile.offset`, the end of the member
# just read; for sparse members the stored, not the expanded, size) passes this multiple of
# `Limits.max_declared_bytes`.
STREAM_CAP_FACTOR = 4

_EXTENDED_HEADER_TYPES = frozenset(
    {
        tarfile.GNUTYPE_LONGNAME,
        tarfile.GNUTYPE_LONGLINK,
        tarfile.XHDTYPE,
        tarfile.XGLTYPE,
        tarfile.SOLARIS_XHDTYPE,
    }
)


class BoundedTarInfo(tarfile.TarInfo):
    """TarInfo that refuses to slurp an oversized extended header into memory."""

    def _proc_member(self, tarfile_obj: tarfile.TarFile) -> tarfile.TarInfo | None:
        if self.type in _EXTENDED_HEADER_TYPES and self.size > MAX_EXTENDED_HEADER_BYTES:
            raise tarfile.HeaderError("oversized extended header")
        return super()._proc_member(tarfile_obj)


def open_tar(path: Path) -> tarfile.TarFile:
    """Open `path` (any compression `r:*` understands) for lazy member listing/streaming."""
    return tarfile.open(
        path,
        mode="r:*",
        tarinfo=BoundedTarInfo,
        encoding="utf-8",
        errors="surrogateescape",
    )
