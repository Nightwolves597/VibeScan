"""Config flags from JSON, ``.env`` and YAML files (spec §6.6).

Nothing here evaluates upload content: JSON goes through ``json.loads`` under a size cap and
a depth cap; ``.env`` and YAML are read line by line with timed regexes, so YAML anchors,
aliases and tags are never resolved (their text is kept as the value).
"""

from __future__ import annotations

import json
from collections import Counter

import regex

from app.analyzers.limits import CONFIG_JSON_MAX_BYTES, CONFIG_MAX_DEPTH
from app.analyzers.model import ConfigFlag
from app.analyzers.textutil import LineIndex, rx_search

SKIP_JSON = ("package-lock.json", "composer.lock")
# Spec §6.6 also lists pnpm's lockfile; it is the only lockfile with a YAML suffix.
SKIP_YAML = ("pnpm-lock.yaml",)

_FALSE = frozenset({"false", "0", "off", "no"})
_TRUE = frozenset({"true", "1", "on", "yes"})

_ENV_LINE = regex.compile(r"^[ \t]*(?:export[ \t]+)?([A-Za-z_][A-Za-z0-9_.\-]*)[ \t]*=(.*)$")
_YAML_KEY = regex.compile(
    r"""^( *)(?:"([^"\n]*)"|'([^'\n]*)'|([A-Za-z0-9_$][^:#\n]*?))[ \t]*:(?:[ \t]+(.*?))?[ \t]*$"""
)
_ANCHOR_ONLY = regex.compile(r"^&[^\s]+$")


def _base(rel: str) -> str:
    return rel.replace("\\", "/").rsplit("/", 1)[-1]


def _kind(rel: str) -> str | None:
    """``json`` / ``env`` / ``yaml`` for a config file, None for anything skipped."""
    norm = rel.replace("\\", "/")
    if "node_modules" in norm.split("/"):
        return None
    base = _base(norm)
    lower = base.lower()
    if lower.endswith(".map"):
        return None
    if lower.endswith(".json"):
        if base in SKIP_JSON or lower.startswith("tsconfig"):
            return None
        return "json"
    if lower.endswith((".yaml", ".yml")):
        return None if base in SKIP_YAML else "yaml"
    if base.startswith(".env"):
        return "env"
    return None


def is_config_file(rel: str) -> bool:
    """True for ``*.json`` (lockfiles, ``tsconfig*.json`` excluded), ``.env*`` and YAML files,
    never under ``node_modules/`` and never ``*.map``."""
    return _kind(rel) is not None


def truthy(value: object) -> bool | None:
    """False for false/0/"false"/"0"/"off"/"no", True for true/1/"true"/"on"/"yes"
    (strings case-insensitive), None for anything else."""
    if isinstance(value, bool):
        return value
    if isinstance(value, int | float):
        if value == 0:
            return False
        if value == 1:
            return True
        return None
    if isinstance(value, str):
        word = value.strip().lower()
        if word in _FALSE:
            return False
        if word in _TRUE:
            return True
    return None


def read_config(rel: str, text: str, counter: Counter) -> tuple[list[ConfigFlag], bool]:
    """``(flags, complete)``: every leaf key of one config file with its 1-based line, and
    whether the file was read to completion (contract R50): JSON accepted by ``json.loads``
    within the size and depth caps, or ``.env`` / YAML scanned with no regex timeout. Only a
    complete file may resolve its old analyzer findings."""
    kind = _kind(rel)
    if kind == "json":
        return _scan_json(rel, text)
    if kind not in ("env", "yaml"):
        return [], False
    before = counter["regex_timeouts"]
    flags = (_scan_env if kind == "env" else _scan_yaml)(rel, text, counter)
    # A timed-out line went unread: the flags found still count, the file is not complete.
    return flags, counter["regex_timeouts"] == before


def scan_config(rel: str, text: str, counter: Counter) -> list[ConfigFlag]:
    """Every leaf key of one config file with its 1-based line; [] when unreadable."""
    return read_config(rel, text, counter)[0]


# --- JSON -------------------------------------------------------------------------------


class _TooDeep(Exception):
    pass


def _scan_json(rel: str, text: str) -> tuple[list[ConfigFlag], bool]:
    if len(text.encode("utf-8", errors="replace")) > CONFIG_JSON_MAX_BYTES:
        return [], False
    try:
        data = json.loads(text)
    except (RecursionError, ValueError):
        return [], False
    if not isinstance(data, dict):
        return [], True  # parsed whole; a top-level array or scalar holds no flags
    lines = LineIndex(text)
    out: list[ConfigFlag] = []
    try:
        _walk_json(data, (), 0, text, lines, rel, out)
    except (_TooDeep, RecursionError):
        return [], False
    return out, True


def _walk_json(
    obj: dict,
    prefix: tuple[str, ...],
    parent_pos: int,
    text: str,
    lines: LineIndex,
    rel: str,
    out: list[ConfigFlag],
) -> None:
    if len(prefix) + 1 > CONFIG_MAX_DEPTH and obj:
        raise _TooDeep
    for key, value in obj.items():
        found = text.find(json.dumps(key), parent_pos)
        pos = parent_pos if found == -1 else found
        path = (*prefix, key)
        if isinstance(value, dict):
            _walk_json(value, path, pos, text, lines, rel, out)
        else:
            out.append(ConfigFlag(rel, lines.line_of(pos), ".".join(path), value, "json"))


# --- .env -------------------------------------------------------------------------------


def _unquote(value: str) -> str:
    """Strip one pair of matching quotes, or an unquoted value's `` #`` comment."""
    value = value.strip()
    if len(value) >= 2 and value[0] in "'\"":
        end = value.find(value[0], 1)
        if end != -1:
            return value[1:end]
    for i, ch in enumerate(value):
        if ch == "#" and (i == 0 or value[i - 1] in " \t"):
            return value[:i].rstrip()
    return value


def _scan_env(rel: str, text: str, counter: Counter) -> list[ConfigFlag]:
    out: list[ConfigFlag] = []
    for number, line in enumerate(text.splitlines(), start=1):
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        match = rx_search(_ENV_LINE, line, counter)
        if match is None:
            continue
        out.append(ConfigFlag(rel, number, match.group(1), _unquote(match.group(2)), "env"))
    return out


# --- YAML -------------------------------------------------------------------------------


def _scan_yaml(rel: str, text: str, counter: Counter) -> list[ConfigFlag]:
    out: list[ConfigFlag] = []
    stack: list[tuple[int, str]] = []  # (indent, key) of the open mappings
    skip_above: int | None = None  # lines indented deeper than this belong to a skipped block
    for number, line in enumerate(text.splitlines(), start=1):
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        indent = len(line) - len(line.lstrip(" "))
        if skip_above is not None:
            if indent > skip_above:
                continue
            skip_above = None
        if indent == 0 and (stripped in ("---", "...") or stripped.startswith("--- ")):
            stack.clear()
            continue
        if stripped == "-" or stripped.startswith("- "):
            skip_above = indent  # list items and their nested lines are not flags
            continue
        match = rx_search(_YAML_KEY, line, counter)
        if match is None:
            continue
        key = next(g for g in (match.group(2), match.group(3), match.group(4)) if g is not None)
        key = key.strip()
        raw = match.group(5) or ""
        while stack and stack[-1][0] >= indent:
            stack.pop()
        dotted = ".".join([*(k for _, k in stack), key])
        if raw[:1] in ("|", ">"):
            skip_above = indent  # block scalar: its text lines are not keys
            continue
        quoted = raw[:1] in ("'", '"')
        value = _unquote(raw)
        if not quoted and (value == "" or rx_search(_ANCHOR_ONLY, value, counter)):
            stack.append((indent, key))  # a mapping opens here
            continue
        out.append(ConfigFlag(rel, number, dotted, value, "yaml"))
    return out
