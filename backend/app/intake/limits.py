"""Frozen snapshot of the Settings values the intake pipeline enforces."""

import sys
from dataclasses import dataclass

from app.config import Settings


@dataclass(frozen=True)
class Limits:
    max_upload_bytes: int
    max_declared_bytes: int
    max_entries: int
    max_file_bytes: int
    max_ratio: int
    max_depth: int
    max_path_chars: int


WINDOWS_MAX_PATH = 259  # MAX_PATH (260) minus the terminating NUL
MIN_PATH_CHARS = 60
_WORKSPACE_ID_PLACEHOLDER = "12345678"  # short_id() is 8 hex characters


def _effective_max_path_chars(s: Settings) -> int:
    """Relative-path budget for an upload entry.

    On Windows, Bandit and Semgrep are spawned with plain paths (no extended-length prefix), so
    `<ws_dir>/<id>/src/<entry>` must fit in MAX_PATH even though extraction itself uses
    extended-length paths. Subtract the fixed prefix (and one separator) from the budget, but
    never go below MIN_PATH_CHARS. Other platforms use the configured value unchanged.
    """
    if sys.platform != "win32":
        return s.max_path_chars
    prefix = len(str(s.ws_dir / _WORKSPACE_ID_PLACEHOLDER / "src"))
    return max(MIN_PATH_CHARS, min(s.max_path_chars, WINDOWS_MAX_PATH - prefix - 1))


def limits_from_settings(s: Settings) -> Limits:
    return Limits(
        max_upload_bytes=s.max_upload_bytes,
        max_declared_bytes=s.max_declared_bytes,
        max_entries=s.max_entries,
        max_file_bytes=s.max_file_bytes,
        max_ratio=s.max_ratio,
        max_depth=s.max_depth,
        max_path_chars=_effective_max_path_chars(s),
    )
