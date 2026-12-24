"""The Semgrep rule set: vendored registry packs plus our own custom rules.

Rule ids are read line by line (no YAML parse, same split as scripts/fetch_rules.py). The vendored
packs are verified through ``scripts/fetch_rules.py::check`` (loaded by path, stdlib only) and the
verdict is cached by the mtimes of the manifest and both packs.
"""

from __future__ import annotations

import functools
import importlib.util
import json
import re
from collections.abc import Sequence
from dataclasses import dataclass
from pathlib import Path, PurePath
from types import ModuleType

from app.config import REPO_ROOT

VENDOR_PACKS = ("default", "nodejsscan")
SMOKE_RULES = "smoke.yaml"
RULE_ID = re.compile(r"^(\s*)-\s+id:\s*(\S+)")
_DRIVE_PREFIX = re.compile(r"^[A-Za-z]:\.")


@dataclass(frozen=True)
class RuleSet:
    configs: tuple[Path, ...]  # vendor default, vendor nodejsscan (if present), sorted custom
    known_ids: frozenset[str]
    pack_of: dict[str, str]  # rule id -> "default" | "nodejsscan" | "custom"
    counts: dict[str, int]  # {"default": n, "nodejsscan": n, "custom": n}
    vendor_ok: bool

    @property
    def rule_count(self) -> int:
        return sum(self.counts.values())

    @property
    def has_custom(self) -> bool:
        return self.counts["custom"] > 0

    @property
    def config_dirs(self) -> tuple[Path, ...]:
        dirs: list[Path] = []
        for config in self.configs:
            if config.parent not in dirs:
                dirs.append(config.parent)
        return tuple(dirs)


@functools.cache
def _fetch_rules() -> ModuleType:
    path = REPO_ROOT / "scripts" / "fetch_rules.py"
    spec = importlib.util.spec_from_file_location("vibescan_fetch_rules", path)
    assert spec is not None and spec.loader is not None, path
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def _mtime(path: Path) -> int | None:
    try:
        return path.stat().st_mtime_ns
    except OSError:
        return None


@functools.lru_cache(maxsize=8)
def _check_cached(vendor_dir: Path, stamps: tuple[int | None, ...]) -> tuple[str, ...]:
    return tuple(_fetch_rules().check(vendor_dir))  # an exception is not cached: retried next time


def vendor_problems(vendor_dir: Path) -> list[str]:
    """``fetch_rules.check`` for the vendored packs, cached by the mtimes of the files it reads."""
    stamps = tuple(
        _mtime(vendor_dir / name)
        for name in ("manifest.json", *(f"{p}.yaml" for p in VENDOR_PACKS))
    )
    try:
        return list(_check_cached(vendor_dir, stamps))
    except (OSError, UnicodeDecodeError, ValueError):
        # An edited or corrupted pack, or one an antivirus holds open for a moment: report it as
        # a problem, never raise (a Semgrep failure must not fail a scan or the health endpoint).
        return [f"{vendor_dir.name} could not be read (run scripts/fetch_rules.py again)"]


vendor_problems.cache_clear = _check_cached.cache_clear  # type: ignore[attr-defined]


def _rule_ids(path: Path) -> list[str]:
    """Rule ids of one rules file: the `- id:` lines at the indentation of the first such line."""
    ids: list[str] = []
    indent: str | None = None
    for line in path.read_text(encoding="utf-8", errors="replace").splitlines():
        match = RULE_ID.match(line)
        if match and (indent is None or match.group(1) == indent):
            indent = match.group(1)
            ids.append(match.group(2).strip("'\""))
    return ids


def load_ruleset(rules_dir: Path) -> RuleSet:
    vendor_dir = rules_dir / "vendor"
    custom_dir = rules_dir / "custom"
    by_pack: list[tuple[str, Path]] = [
        (pack, vendor_dir / f"{pack}.yaml")
        for pack in VENDOR_PACKS
        if (vendor_dir / f"{pack}.yaml").is_file()
    ]
    if custom_dir.is_dir():
        customs = sorted(
            (p for p in custom_dir.iterdir() if p.suffix in (".yaml", ".yml") and p.is_file()),
            key=lambda p: p.name,
        )
        by_pack += [("custom", p) for p in customs if p.name != SMOKE_RULES]
    counts = {"default": 0, "nodejsscan": 0, "custom": 0}
    pack_of: dict[str, str] = {}
    for pack, path in by_pack:
        ids = _rule_ids(path)
        counts[pack] += len(ids)
        for rule_id in ids:
            pack_of.setdefault(rule_id, pack)
    vendor_ok = all((vendor_dir / f"{pack}.yaml").is_file() for pack in VENDOR_PACKS)
    vendor_ok = vendor_ok and not vendor_problems(vendor_dir)
    return RuleSet(
        configs=tuple(path for _, path in by_pack),
        known_ids=frozenset(pack_of),
        pack_of=pack_of,
        counts=counts,
        vendor_ok=vendor_ok,
    )


def semgrep_rules_status(rules_dir: Path) -> dict:
    vendor_dir = rules_dir / "vendor"
    problems = vendor_problems(vendor_dir)
    rule_count: int | None = None
    fetched_at: str | None = None
    try:
        packs = json.loads((vendor_dir / "manifest.json").read_text(encoding="utf-8"))["packs"]
        rule_count = sum(int(entry["rules"]) for entry in packs.values())
        fetched = packs["default"]["fetched_at"]
        fetched_at = fetched if isinstance(fetched, str) else None
    except (OSError, ValueError, KeyError, TypeError, AttributeError):
        pass
    return {
        "available": not problems,
        "rule_count": rule_count,
        "fetched_at": fetched_at,
        "problems": problems,
    }


def _dotted_dir(directory: PurePath) -> str:
    skip = (directory.anchor, "/", "\\")
    return ".".join(part for part in directory.parts if part not in skip)


def strip_config_prefix(
    check_id: str, known_ids: frozenset[str], config_dirs: Sequence[PurePath] = ()
) -> tuple[str, bool]:
    """Remove the machine path Semgrep prefixes to rule ids: (rule id, unresolved)."""
    parts = check_id.split(".")
    for i in range(len(parts)):
        suffix = ".".join(parts[i:])
        if suffix in known_ids:
            return suffix, False
    bare = _DRIVE_PREFIX.sub("", check_id)
    prefixes = sorted(
        (prefix + "." for prefix in map(_dotted_dir, config_dirs) if prefix),
        key=len,
        reverse=True,
    )
    for prefix in prefixes:
        if bare.startswith(prefix) and len(bare) > len(prefix):
            return bare[len(prefix) :], False
    # Unresolved: keep only the last two segments, never a raw id that may hold a machine path.
    return ".".join(parts[-2:]), True
