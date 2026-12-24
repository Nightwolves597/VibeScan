"""Route path normalisation (spec §5.5) and Next.js matcher translation.

Normalised paths join prefixes with exactly one ``/``, keep a trailing ``/`` only for Django,
write params as ``:name``, catch-alls as ``*name`` and optionals as ``:name?``, start unknown
prefixes with ``…``, replace control characters with ``?`` and stop at 256 characters.
"""

from __future__ import annotations

import re
from collections.abc import Sequence

import regex

from app.analyzers.limits import REGEX_TIMEOUT_S
from app.analyzers.textutil import strip_controls

MAX_PATH = 256
UNKNOWN_PREFIX = "…"

# Inputs come from upload literals; conversions only shrink text, so anything past this many
# characters could never reach the 256-character output.
_MAX_INPUT = 16 * MAX_PATH

_ANGLE_PARAM = regex.compile(r"<(?:([^<>:]+):)?([^<>:]+)>")  # Flask and Django
_FASTAPI_PARAM = regex.compile(r"\{([^{}:]+)(?::([^{}]+))?\}")
_BRACKET = regex.compile(r"\[([^\[\]]+)\]")

_NAME_START = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ_$"
_NAME_CHARS = _NAME_START + "0123456789"
_LOOKAHEAD_CHARS = frozenset(_NAME_CHARS + "./|-")
_MATCHER_SPECIAL = frozenset("():{}*+?\\[]^$")


def _sub(rx: regex.Pattern, repl, text: str) -> str:
    try:
        return rx.sub(repl, text, timeout=REGEX_TIMEOUT_S)
    except TimeoutError:
        return text


def join_paths(*parts: str) -> str:
    """Join route fragments with single slashes; a trailing ``/`` on the last non-empty part
    is kept (``normalize_path`` decides whether it survives)."""
    segments: list[str] = []
    trailing = False
    for part in parts:
        if not part:
            continue
        segments.extend(s for s in part.split("/") if s)
        trailing = part.endswith("/")
    if segments and segments[0] == UNKNOWN_PREFIX:
        rest = "/".join(segments[1:])
        out = UNKNOWN_PREFIX + ("/" + rest if rest else "")
    else:
        out = "/" + "/".join(segments)
    if trailing and segments and not out.endswith("/"):
        out += "/"
    return out


def normalize_path(path: str, *, framework: str) -> str:
    """Collapse slashes, ensure a leading ``/`` (or ``…``), drop a trailing ``/`` except for
    Django, replace control characters with ``?`` and cap at ``MAX_PATH``."""
    out = join_paths(strip_controls(path[:_MAX_INPUT], _MAX_INPUT))
    if framework != "django" and len(out) > 1 and out.endswith("/"):
        out = out[:-1]
    return out[:MAX_PATH]


def _angle_param(match: regex.Match) -> str:
    converter, name = match.group(1), match.group(2).strip()
    return ("*" if converter and converter.strip() == "path" else ":") + name


def flask_path(rule: str) -> str:
    """``/u/<int:id>/<path:rest>`` → ``/u/:id/*rest``."""
    return normalize_path(_sub(_ANGLE_PARAM, _angle_param, rule[:_MAX_INPUT]), framework="flask")


def fastapi_path(path: str) -> str:
    """``/orders/{order_id}/{p:path}`` → ``/orders/:order_id/*p``."""

    def repl(match: regex.Match) -> str:
        name, converter = match.group(1).strip(), match.group(2)
        return ("*" if converter and converter.strip() == "path" else ":") + name

    return normalize_path(_sub(_FASTAPI_PARAM, repl, path[:_MAX_INPUT]), framework="fastapi")


def django_path(route: str) -> str:
    """``customer/<str:cid>/`` → ``/customer/:cid/`` (the trailing slash is significant)."""
    return normalize_path(_sub(_ANGLE_PARAM, _angle_param, route[:_MAX_INPUT]), framework="django")


def _convention_segment(segment: str) -> str | None:
    """One file-system segment → its path segment, or None when it adds nothing."""
    if not segment or segment == "index":
        return None
    if segment.startswith("(") and segment.endswith(")"):
        return None  # route group
    if segment.startswith("[[") and segment.endswith("]]"):
        inner = segment[2:-2]
        if inner.startswith("..."):
            return "*" + inner[3:] + "?"
        return ":" + inner.split("=", 1)[0] + "?"
    if segment.startswith("[") and segment.endswith("]") and "[" not in segment[1:-1]:
        inner = segment[1:-1]
        if inner.startswith("..."):
            return "*" + inner[3:]
        return ":" + inner.split("=", 1)[0]

    def repl(match: regex.Match) -> str:
        return ":" + match.group(1).lstrip(".").split("=", 1)[0]

    return _sub(_BRACKET, repl, segment)


def convention_path(segments: Sequence[str]) -> str:
    """File-convention frameworks (Next.js, SvelteKit, Nuxt): ``index`` and ``(group)``
    segments collapse, ``[id]`` / ``[id=matcher]`` → ``:id``, ``[...slug]`` → ``*slug``,
    ``[[...slug]]`` → ``*slug?``, ``[[opt]]`` → ``:opt?``."""
    parts = [p for p in (_convention_segment(s) for s in segments) if p]
    return normalize_path("/".join(parts), framework="nextjs")


def _lookahead_group(matcher: str, start: int) -> int:
    """End offset of a ``(.*)`` or ``((?!a|b/c).*)`` group starting at ``start``, else -1."""
    if matcher.startswith("(.*)", start):
        return start + 4
    if not matcher.startswith("((?!", start):
        return -1
    pos = start + 4
    while pos < len(matcher) and matcher[pos] in _LOOKAHEAD_CHARS:
        pos += 1
    if pos == start + 4 or not matcher.startswith(").*)", pos):
        return -1
    return pos + 4


def matcher_regex(matcher: str) -> str | None:
    """Translate one Next.js ``config.matcher`` entry into an anchored regex, or None.

    ``/:p*`` → ``(?:/.*)?``, ``/:p+`` → ``/.+``, ``/:p?`` → ``(?:/[^/]+)?``, ``/:p`` →
    ``/[^/]+``; a whole ``(.*)`` group and the ``((?!a|b).*)`` negative-lookahead form are kept
    verbatim; other literal text is escaped. Anything else that carries matcher syntax (custom
    param patterns, stray ``:`` ``(`` ``)`` ``*`` …) is None: the guard scope is unknown.
    """
    out: list[str] = []
    literal: list[str] = []
    pos = 0
    n = len(matcher)

    def flush() -> None:
        if literal:
            out.append(re.escape("".join(literal)))
            literal.clear()

    while pos < n:
        ch = matcher[pos]
        if ch == "/" and pos + 1 < n and matcher[pos + 1] == ":":
            end = pos + 2
            if end >= n or matcher[end] not in _NAME_START:
                return None
            while end < n and matcher[end] in _NAME_CHARS:
                end += 1
            modifier = matcher[end] if end < n else ""
            if modifier in ("*", "+", "?"):
                end += 1
            if end < n and matcher[end] not in "/":
                return None  # a custom pattern such as :id(\d+), or text glued to the param
            flush()
            out.append({"*": "(?:/.*)?", "+": "/.+", "?": "(?:/[^/]+)?"}.get(modifier, "/[^/]+"))
            pos = end
            continue
        if ch == "(":
            end = _lookahead_group(matcher, pos)
            if end == -1:
                return None
            flush()
            out.append(matcher[pos:end])
            pos = end
            continue
        if ch in _MATCHER_SPECIAL:
            return None
        literal.append(ch)
        pos += 1
    flush()
    return "^" + "".join(out) + "$"
