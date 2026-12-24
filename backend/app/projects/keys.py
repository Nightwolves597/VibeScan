"""Project name helpers: the stored display name, the matching key and the rename clash key."""

import re

# Longest first (part of the contract).
ARCHIVE_EXTENSIONS: tuple[str, ...] = (
    ".tar.gz",
    ".tar.bz2",
    ".tar.xz",
    ".tbz2",
    ".tgz",
    ".txz",
    ".zip",
    ".tar",
)
DUPLICATE_SUFFIX = re.compile(r"(?: \(\d+\)| - Copy)$")
UNTITLED = "untitled"


def project_display_name(display_name: str | None) -> str:
    """The name a new or backfilled project gets: one archive extension and one browser-duplicate
    suffix removed, whitespace trimmed, case kept. Empty result -> "untitled"."""
    name = (display_name or "").strip()
    lowered = name.lower()
    for ext in ARCHIVE_EXTENSIONS:
        if lowered.endswith(ext):
            name = name[: -len(ext)]
            break
    name = name.strip()
    name = DUPLICATE_SUFFIX.sub("", name, count=1).strip()
    return name or UNTITLED


def project_key(display_name: str | None) -> str:
    """Matching key (casefolded display name). Never stored as a project name."""
    return project_display_name(display_name).casefold()


def name_key(name: str) -> str:
    """Rename clash key: the whole name, trimmed and casefolded, nothing else stripped."""
    return name.strip().casefold()
