"""Safe text helpers for upload content: constant folding, control stripping, timed regexes.

Nothing here evaluates upload content: ``const_value`` folds a small, bounded subset of
literal expressions itself and refuses everything else.
"""

from __future__ import annotations

import ast
import math
import re
from bisect import bisect_left
from collections import Counter
from collections.abc import Mapping

import regex

from app.analyzers.limits import REGEX_TIMEOUT_S

# Literal copy of app.findings.normalize.LOW_CONFIDENCE_PATH (the child may not import
# app.findings); a unit test pins the two patterns equal.
LOW_CONFIDENCE_PATH = re.compile(
    r"(^|/)(tests?|__tests__|fixtures)/|(^|/)test_[^/]*\.py$|(^|/)conftest\.py$"
    r"|\.spec\.|_test\.py$|\.example$|settings/dev\.py$"
)

_MAX_NUMBER = 10**15
_MAX_SEQUENCE = 1_000_000  # chars of a folded string / items of a folded list


class NotConst:
    """Sentinel type: the expression is not a constant we are willing to fold."""

    _instance: NotConst | None = None

    def __new__(cls) -> NotConst:
        if cls._instance is None:
            cls._instance = super().__new__(cls)
        return cls._instance

    def __repr__(self) -> str:
        return "NOT_CONST"


NOT_CONST = NotConst()


def _is_number(value: object) -> bool:
    return isinstance(value, int | float) and not isinstance(value, bool)


def _number_ok(value: object) -> bool:
    if isinstance(value, float) and not math.isfinite(value):
        return False
    return abs(value) <= _MAX_NUMBER  # type: ignore[arg-type]


def _fold_binop(op: ast.operator, left: object, right: object) -> object:
    if _is_number(left) and _is_number(right):
        if not (_number_ok(left) and _number_ok(right)):
            return NOT_CONST  # bounded operands keep every operation below cheap
        if isinstance(op, ast.Add):
            result = left + right  # type: ignore[operator]
        elif isinstance(op, ast.Sub):
            result = left - right  # type: ignore[operator]
        elif isinstance(op, ast.Mult):
            result = left * right  # type: ignore[operator]
        elif isinstance(op, ast.FloorDiv):
            if right == 0:
                return NOT_CONST
            result = left // right  # type: ignore[operator]
        else:
            return NOT_CONST
        return result if _number_ok(result) else NOT_CONST
    if isinstance(op, ast.Add):
        if isinstance(left, str) and isinstance(right, str):
            return left + right if len(left) + len(right) <= _MAX_SEQUENCE else NOT_CONST
        if isinstance(left, list) and isinstance(right, list):
            return left + right if len(left) + len(right) <= _MAX_SEQUENCE else NOT_CONST
    return NOT_CONST


def _fold(node: ast.AST, env: Mapping[str, object], depth: int) -> object:
    if isinstance(node, ast.Constant):
        return node.value
    if isinstance(node, ast.Name):
        return env[node.id] if node.id in env else NOT_CONST
    if depth <= 0:
        return NOT_CONST
    if isinstance(node, ast.List | ast.Tuple | ast.Set):
        items = []
        for elt in node.elts:
            value = _fold(elt, env, depth - 1)
            if value is NOT_CONST:
                return NOT_CONST
            items.append(value)
        return items
    if isinstance(node, ast.Dict):
        out: dict[object, object] = {}
        for key_node, value_node in zip(node.keys, node.values, strict=True):
            if key_node is None:  # {**spread}
                return NOT_CONST
            key = _fold(key_node, env, depth - 1)
            if not isinstance(key, str | int | float | bool | type(None)):
                return NOT_CONST
            value = _fold(value_node, env, depth - 1)
            if value is NOT_CONST:
                return NOT_CONST
            out[key] = value
        return out
    if isinstance(node, ast.UnaryOp):
        operand = _fold(node.operand, env, depth - 1)
        if operand is NOT_CONST:
            return NOT_CONST
        if isinstance(node.op, ast.Not):
            return not operand
        if _is_number(operand) and isinstance(node.op, ast.USub):
            return -operand  # type: ignore[operator]
        if _is_number(operand) and isinstance(node.op, ast.UAdd):
            return operand
        return NOT_CONST
    if isinstance(node, ast.BinOp):
        left = _fold(node.left, env, depth - 1)
        if left is NOT_CONST:
            return NOT_CONST
        right = _fold(node.right, env, depth - 1)
        if right is NOT_CONST:
            return NOT_CONST
        return _fold_binop(node.op, left, right)
    return NOT_CONST


def const_value(node: ast.AST, env: Mapping[str, object] | None = None, depth: int = 8) -> object:
    """Fold a literal expression, or return ``NOT_CONST``.

    Accepts constants, lists/tuples/sets (as lists), dicts with constant keys, unary
    ``- + not``, ``+ - * //`` on two numbers, ``+`` on two strings or two lists, and names
    found in ``env``. At most ``depth`` nested containers/operators are followed. ``**``,
    ``str * int`` and ``list * int`` are always refused, as is any numeric result whose
    magnitude exceeds 10**15.
    """
    return _fold(node, env or {}, depth)


_CONTROLS = {code: "?" for code in (*range(0x20), 0x7F)}


def strip_controls(text: str, cap: int) -> str:
    """Replace ``\\x00-\\x1f`` and ``\\x7f`` with ``?``, then cut to ``cap`` characters."""
    return text.translate(_CONTROLS)[:cap]


def rx_search(
    rx: regex.Pattern, text: str, counter: Counter, *, timeout: float = REGEX_TIMEOUT_S
) -> regex.Match | None:
    """``rx.search`` with a timeout; a timeout counts ``regex_timeouts`` and returns None."""
    try:
        return rx.search(text, timeout=timeout)
    except TimeoutError:  # the regex module raises the builtin TimeoutError
        counter["regex_timeouts"] += 1
        return None


def rx_finditer(
    rx: regex.Pattern, text: str, counter: Counter, *, timeout: float = REGEX_TIMEOUT_S
) -> list[regex.Match]:
    """Every match of ``rx`` in ``text``; on a timeout counts ``regex_timeouts`` and returns
    the matches found before it."""
    found: list[regex.Match] = []
    try:
        for match in rx.finditer(text, timeout=timeout):
            found.append(match)
    except TimeoutError:
        counter["regex_timeouts"] += 1
    return found


class LineIndex:
    """Offset → 1-based line number, by bisecting the newline offsets."""

    def __init__(self, text: str) -> None:
        newlines: list[int] = []
        pos = text.find("\n")
        while pos != -1:
            newlines.append(pos)
            pos = text.find("\n", pos + 1)
        self._newlines = newlines

    def line_of(self, offset: int) -> int:
        return bisect_left(self._newlines, offset) + 1
