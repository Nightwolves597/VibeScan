"""A linear, allocation-bounded JS/TS/JSX/TSX tokenizer and call-argument splitter (spec §5.3.4).

It never evaluates anything: it reads identifiers, numbers, punctuation, ``'…'``/``"…"``
strings, template literals and regex literals, drops comments, and stamps every token with the
1-based line of its first character. JSX markup and TypeScript types are tolerated: they only add
tokens.

How it stays linear:

* One master ``regex`` pattern, which never backtracks more than once over a character, is
  walked left to right with ``finditer`` in chunks of at most 4096 matches. Each chunk gets a
  fresh iterator and so its own ``REGEX_TIMEOUT_S`` budget (the ``regex`` module counts a
  ``finditer`` timeout across the whole iteration); a chunk that still times out stops the
  tokenizer (``truncated``).
* The regex-literal rule is decided inside the pattern: an empty ``rx`` group records, at the
  first character after the previous token, whether that token was one of
  ``( , = : [ ! & | ? { } ;``, one of ``return typeof case do else``, or the start of input.
  The rule looks at the last character of a multi-character punctuator (``==``, ``&&``,
  ``||``, ``??`` all end in a listed character).
* Strings end at the closing quote, a newline (unterminated) or the end of input. Templates whose
  substitutions are simple are read by the pattern; any other template is read by
  ``_scan_template``, which tracks nesting with an explicit stack (never recursion).
* Bracket matching for ``match_close`` / ``split_call`` is one explicit-stack pass, built
  lazily and cached on the token list ``tokenize`` returns, so each lookup is O(1).

String and template values are the raw source text between the delimiters (escapes are kept as
written). A template with a substitution keeps ``value = ""`` and the literal text before its
first ``${`` in ``head``.
"""

from __future__ import annotations

from bisect import bisect_right
from collections import deque
from collections.abc import Sequence
from dataclasses import dataclass
from itertools import accumulate, islice, repeat
from operator import add, attrgetter

import regex

from app.analyzers.limits import JS_MAX_TOKENS, REGEX_TIMEOUT_S


@dataclass(frozen=True, slots=True)
class Token:
    kind: str  # "id" | "num" | "str" | "tpl" | "regex" | "punct"
    value: str  # str: contents without quotes; tpl: full text only when it has no ${...}, else ""
    line: int  # 1-based line of the token's first character
    head: str = ""  # tpl with substitutions: the literal text before the first "${"


@dataclass(frozen=True)
class TokenStream:
    tokens: list[Token]
    truncated: bool


class _Tokens(list):
    """The token list ``tokenize`` returns; carries the lazily built bracket table."""

    __slots__ = ("_close",)

    def __init__(self) -> None:
        super().__init__()
        self._close: list[int] | None = None


# --- the master pattern -------------------------------------------------------------------

# Why plain (backtracking) quantifiers are safe here: after _SKIP every alternative but the two
# template ones ends in something optional, and the last alternatives always match, so the
# engine never backtracks into _SKIP or a token. The template alternatives can fail (no closing
# backtick); their loops take exactly one way through each character and are possessive, so a
# failure costs one linear pass. (The regex module runs possessive quantifiers about twice as
# slowly as plain ones, hence not everywhere.)
_CTX = r"(?:(?<=[(,=:\[!&|?{};]|\breturn|\btypeof|\bcase|\bdo|\belse|^)(?P<rx>))?"
_SKIP = r"(?:\s+|//[^\n]*|/\*(?:[^*]|\*(?!/))*(?:\*/)?)*"
_TPL_CH = r"(?:[^`\\$]|\\[\s\S]|\$(?!\{))"
_SIMPLE_SUB = r"\$\{(?:[^{}`'\"/\\]|'(?:[^'\\\n\r]|\\[\s\S])*'|\"(?:[^\"\\\n\r]|\\[\s\S])*\")*+\}"
_STR_BODY = r"(?:[^{q}\\\n\r]+|\\(?:\r\n|[\s\S]))*"

_G_ID, _G_NUM, _G_SQ, _G_DQ, _G_TPL, _G_TPL_SUB, _G_REGEX, _G_TICK, _G_PUNCT, _G_END = range(2, 12)
_MASTER = regex.compile(
    _CTX
    + _SKIP
    + r"(?:"
    + r"((?:[^\W\d]|\$)[\w$]*)"  # 2 identifier
    + r"|(\.?\d(?:\w|\.(?=\d)|(?<=[eE])[+-])*)"  # 3 number
    + r"|'("
    + _STR_BODY.format(q="'")
    + r")'?"  # 4 '…'
    + r"|\"("
    + _STR_BODY.format(q='"')
    + r")\"?"  # 5 "…"
    + r"|`("
    + _TPL_CH
    + r"*+)`"  # 6 template without substitution
    + r"|`("
    + _TPL_CH
    + r"*+)"
    + _SIMPLE_SUB
    + r"(?:"
    + _TPL_CH
    + r"|"
    + _SIMPLE_SUB
    + r")*+`"  # 7 template whose substitutions hold no braces, templates or comments
    + r"|(?(rx)(/(?:[^/\\\[\n\r]|\\[^\n\r]|\[(?:[^\]\\\n\r]|\\[^\n\r])*\]?)*/?[\w$]*)|(?!))"  # 8
    + r"|(`)"  # 9 any other template: read by _scan_template
    + r"|(===|!==|\.\.\.|=>|==|!=|\?\.(?!\d)|&&|\|\||\?\?|(?s:.))"  # 10 punctuation
    + r"|()\Z"  # 11 end of input (keeps trailing whitespace from being searched twice)
    + r")"
)
_KIND_OF_GROUP = (None, None, "id", "num", "str", "str", "tpl", "tpl", "regex", None, "punct", None)

# _scan_template stops
_TPL_TEXT_STOP = regex.compile(r"[`\\]|\$\{")
_SUB_STOP = regex.compile(r"[{}`'\"]|/[/*]")
_STR_REST = {
    "'": regex.compile(_STR_BODY.format(q="'") + r"'?"),
    '"': regex.compile(_STR_BODY.format(q='"') + r'"?'),
}

_FIRST_CHUNK = 4
_MAX_CHUNK = 4096

_lastindex = attrgetter("lastindex")


def _line_ends(text: str) -> list[int]:
    """Index of the first character of each following line (bisect to get 1-based lines)."""
    return list(accumulate(map(add, map(len, text.split("\n")), repeat(1))))


def _scan_template(text: str, start: int) -> tuple[int, str, str]:
    """Read the template literal whose backtick is at ``start``: ``(end, value, head)``.

    Nesting is a stack: ``-1`` is template text, a number is the open-brace depth of the
    current ``${…}``. Every search starts where the last one ended, so the scan is linear.
    """
    n = len(text)
    stack = [-1]
    pos = start + 1
    head: str | None = None
    while stack:
        if stack[-1] < 0:
            m = _TPL_TEXT_STOP.search(text, pos, timeout=REGEX_TIMEOUT_S)
            if m is None:
                pos = n
                break
            stop = m.group()
            if stop == "\\":
                pos = min(m.end() + 1, n)
            elif stop == "`":
                stack.pop()
                pos = m.end()
            else:  # "${"
                if head is None and len(stack) == 1:
                    head = text[start + 1 : m.start()]
                stack.append(0)
                pos = m.end()
            continue
        m = _SUB_STOP.search(text, pos, timeout=REGEX_TIMEOUT_S)
        if m is None:
            pos = n
            break
        stop = m.group()
        pos = m.end()
        if stop == "{":
            stack[-1] += 1
        elif stop == "}":
            if stack[-1] == 0:
                stack.pop()
            else:
                stack[-1] -= 1
        elif stop == "`":
            stack.append(-1)
        elif stop in _STR_REST:
            pos = _STR_REST[stop].match(text, pos, timeout=REGEX_TIMEOUT_S).end()
        elif stop == "//":
            nl = text.find("\n", pos)
            pos = n if nl < 0 else nl
        else:  # "/*"
            close = text.find("*/", pos)
            pos = n if close < 0 else close + 2
    if head is not None:
        return pos, "", head
    return pos, text[start + 1 : pos if stack else pos - 1], ""


def tokenize(text: str, *, max_tokens: int = JS_MAX_TOKENS) -> TokenStream:
    """Tokenize JS/TS source; stops (``truncated``) after ``max_tokens`` tokens."""
    tokens = _Tokens()
    truncated = False
    ends = _line_ends(text)
    pos = 0
    size = _FIRST_CHUNK
    it = _MASTER.finditer(text, pos, timeout=REGEX_TIMEOUT_S)
    while True:
        try:
            chunk = list(islice(it, size))
        except TimeoutError:  # the regex module raises the builtin TimeoutError
            truncated = True
            break
        while chunk and chunk[-1].lastindex == _G_END:
            chunk.pop()
        if not chunk:
            break
        groups = list(map(_lastindex, chunk))
        try:
            cut = groups.index(_G_TICK)
        except ValueError:
            cut = len(chunk)
        room = max_tokens - len(tokens)
        if cut > room:
            cut = room
            truncated = True
        if cut:
            _append(tokens, chunk[:cut], groups[:cut], ends)
        if truncated:
            break
        if cut == len(chunk):
            pos = chunk[-1].end()
            size = min(size * 2, _MAX_CHUNK)
        else:  # a template the pattern could not read in one go
            if len(tokens) >= max_tokens:
                truncated = True
                break
            start = chunk[cut].start(_G_TICK)
            try:
                pos, value, head = _scan_template(text, start)
            except TimeoutError:
                truncated = True
                break
            tokens.append(Token("tpl", value, bisect_right(ends, start) + 1, head))
            size = _FIRST_CHUNK
        it = _MASTER.finditer(text, pos, timeout=REGEX_TIMEOUT_S)
    return TokenStream(tokens=tokens, truncated=truncated)


def _append(tokens: list[Token], matches: list, groups: list[int], ends: list[int]) -> None:
    """Turn a run of master-pattern matches into tokens (bulk, C-level where it can be)."""
    group_of = type(matches[0]).group
    start_of = type(matches[0]).start
    values = list(map(group_of, matches, groups))
    lines = list(
        map(add, map(bisect_right, repeat(ends), map(start_of, matches, groups)), repeat(1))
    )
    kinds = list(map(_KIND_OF_GROUP.__getitem__, groups))
    heads = [""] * len(values)
    at = -1
    while True:
        try:
            at = groups.index(_G_TPL_SUB, at + 1)
        except ValueError:
            break
        heads[at] = values[at]
        values[at] = ""
    tokens.extend(_make_tokens(kinds, values, lines, heads))


_SET_KIND = Token.kind.__set__  # type: ignore[attr-defined]
_SET_VALUE = Token.value.__set__  # type: ignore[attr-defined]
_SET_LINE = Token.line.__set__  # type: ignore[attr-defined]
_SET_HEAD = Token.head.__set__  # type: ignore[attr-defined]


def _make_tokens(kinds: list, values: list, lines: list, heads: list) -> list[Token]:
    """``list(map(Token, kinds, values, lines, heads))``, about three times faster.

    The generated ``__init__`` of a frozen dataclass runs ``object.__setattr__`` per field in
    Python; filling the four slots column by column through their descriptors stays in C.
    Every slot is set, so the objects are indistinguishable from ``Token(...)`` ones (a unit
    test pins that).
    """
    out = list(map(object.__new__, repeat(Token, len(kinds))))
    for setter, column in (
        (_SET_KIND, kinds),
        (_SET_VALUE, values),
        (_SET_LINE, lines),
        (_SET_HEAD, heads),
    ):
        deque(map(setter, out, column), maxlen=0)
    return out


# --- brackets and calls ---------------------------------------------------------------------

_OPEN = {"(": ")", "[": "]", "{": "}"}
_CLOSE = {")": "(", "]": "[", "}": "{"}


def _bracket_table(tokens: Sequence[Token]) -> list[int]:
    """``table[i]`` = index of the token closing the opener at ``i`` (else -1).

    A closer pops back to its own kind of opener when one is open (the openers it skips stay
    unterminated); a closer with no open opener of its kind is ignored. Each opener is pushed
    and popped once, so the pass is linear.
    """
    table = [-1] * len(tokens)
    stack: list[int] = []
    open_count = {"(": 0, "[": 0, "{": 0}
    for i, tok in enumerate(tokens):
        if tok.kind != "punct":
            continue
        v = tok.value
        if v in _OPEN:
            stack.append(i)
            open_count[v] += 1
        elif v in _CLOSE:
            want = _CLOSE[v]
            if not open_count[want]:
                continue
            while True:
                j = stack.pop()
                opener = tokens[j].value
                open_count[opener] -= 1
                if opener == want:
                    table[j] = i
                    break
    return table


def _table(tokens: Sequence[Token]) -> list[int]:
    if isinstance(tokens, _Tokens):
        cached = tokens._close
        if cached is None or len(cached) != len(tokens):
            cached = tokens._close = _bracket_table(tokens)
        return cached
    return _bracket_table(tokens)


def _is_opener(tokens: Sequence[Token], i: int) -> bool:
    return 0 <= i < len(tokens) and tokens[i].kind == "punct" and tokens[i].value in _OPEN


def match_close(tokens: Sequence[Token], i: int) -> int:
    """Index of the bracket closing ``tokens[i]``; -1 if unterminated or not an opener."""
    if not _is_opener(tokens, i):
        return -1
    return _table(tokens)[i]


def split_call(tokens: Sequence[Token], i: int) -> list[tuple[int, int]]:
    """Top-level comma-separated argument ranges ``[start, end)`` of the bracket at ``i``.

    Empty for ``()``, for an unterminated bracket and when ``tokens[i]`` is not an opener; a
    trailing comma adds no empty argument.
    """
    if not _is_opener(tokens, i):
        return []
    table = _table(tokens)
    close = table[i]
    if close < 0:
        return []
    ranges: list[tuple[int, int]] = []
    start = j = i + 1
    while j < close:
        tok = tokens[j]
        if tok.kind == "punct":
            if tok.value == ",":
                ranges.append((start, j))
                start = j + 1
            elif tok.value in _OPEN and table[j] > j:
                j = table[j]
        j += 1
    if start < close:
        ranges.append((start, close))
    return ranges


def string_value(tok: Token) -> str | None:
    """The text of a ``str`` token, or of a ``tpl`` token without substitution; else None.

    A template with a substitution has ``value == ""``, so an empty template literal reads as
    None as well (it never names anything).
    """
    if tok.kind == "str":
        return tok.value
    if tok.kind == "tpl" and tok.value:
        return tok.value
    return None
