"""Rename scanner-control files inside the extracted tree so an upload cannot silence scanners."""

import os
from pathlib import Path

from app.intake.workspace import fs_path

QUARANTINE_FILES = {".semgrepignore", ".semgrep.yml", ".semgrep.yaml", ".bandit", "bandit.yaml"}
QUARANTINE_DIRS = {".semgrep"}
QUARANTINE_SUFFIX = ".vibescan-quarantined"


def _is_link(path: str) -> bool:
    return os.path.islink(path) or os.path.isjunction(path)


def _unique_target(path: str) -> str:
    target = path + QUARANTINE_SUFFIX
    counter = 2
    while os.path.lexists(target):
        target = f"{path}{QUARANTINE_SUFFIX}.{counter}"
        counter += 1
    return target


def quarantine_scanner_configs(src: Path) -> list[str]:
    """Rename matches to *.vibescan-quarantined (run BEFORE make_readonly); return rel paths.

    Names match case-insensitively. Symlinks and junctions are never followed or renamed, and
    a quarantined directory is renamed once and not descended into.
    """
    base = fs_path(src)
    base_path = Path(base)
    found: list[str] = []
    for dirpath, dirnames, filenames in os.walk(base, topdown=True, followlinks=False):
        rel_dir = Path(dirpath).relative_to(base_path).as_posix()
        prefix = "" if rel_dir == "." else rel_dir + "/"
        for dname in list(dirnames):
            candidate = os.path.join(dirpath, dname)
            if _is_link(candidate):
                dirnames.remove(dname)
                continue
            if dname.casefold() in QUARANTINE_DIRS:
                os.rename(candidate, _unique_target(candidate))
                dirnames.remove(dname)
                found.append(prefix + dname)
        for fname in filenames:
            candidate = os.path.join(dirpath, fname)
            if _is_link(candidate):
                continue
            if fname.casefold() in QUARANTINE_FILES:
                os.rename(candidate, _unique_target(candidate))
                found.append(prefix + fname)
    return sorted(found)
