"""Text hygiene for the AI layer.

Output side: ``clean_text`` makes model text safe to show (no links, markup or control
characters, bounded length). Input side: ``clean_code_line`` neutralises hostile characters in
scanned code before it goes into a prompt, and ``scan_injection`` finds code that talks to AI
tools so it can be reported as a visible finding.
"""

import re
import unicodedata
from collections.abc import Sequence

import regex

from app.findings.schema import FindingDraft

LINE_MAX = 400
INJECTION_TIMEOUT_S = 0.25

_FORBIDDEN_RANGES = (
    (0x061C, 0x061C),
    (0x200B, 0x200F),
    (0x2028, 0x202E),
    (0x2060, 0x2069),
    (0x206A, 0x206F),
    (0xFEFF, 0xFEFF),
    (0xE0000, 0xE007F),
)
FORBIDDEN_CHARS = frozenset(chr(c) for lo, hi in _FORBIDDEN_RANGES for c in range(lo, hi + 1))

# Invisible in display but not format characters (Cf), so ``_hidden`` alone would miss them:
# combining grapheme joiner, variation selectors and the Hangul fillers. Output side only.
_INVISIBLE_RANGES = (
    (0x034F, 0x034F),
    (0x115F, 0x1160),
    (0x3164, 0x3164),
    (0xFE00, 0xFE0F),
    (0xFFA0, 0xFFA0),
    (0xE0100, 0xE01EF),
)
INVISIBLE_CHARS = frozenset(chr(c) for lo, hi in _INVISIBLE_RANGES for c in range(lo, hi + 1))

_IMAGE = re.compile(r"!\[[^\]]*\]\([^)]*\)")
_LINK = re.compile(r"\[([^\]]*)\]\([^)]*\)")
# Schemes that name a network or file location: matched even when the model splits them with
# whitespace or newlines ("https:\nevil.com", "https: //evil.com") or drops a slash.
_NET_SCHEMES = r"(?:https?|s?ftps?|wss?|file|ssh|git|svn|smb|ldaps?|telnet|gopher|irc)"
_URL = re.compile(
    "|".join(
        (
            # any scheme with "://" (the original rule), backslashes too ("evil:\\\\host")
            r"[a-z][a-z0-9+.-]{0,30}://\S*",
            r"[a-z][a-z0-9+.-]{1,30}:[/\\]{2}\S*",
            # any scheme glued to one slash ("https:/evil.com"); a lone drive letter is a path
            r"[a-z][a-z0-9+.-]{1,30}:[/\\]\S+",
            # network schemes: slashes after optional whitespace, or a bare dotted host
            rf"\b{_NET_SCHEMES}\s*:(?:\s*[/\\])+\s*\S*",
            rf"\b{_NET_SCHEMES}\s*:\s*[\w-]+(?:\.[\w-]+)+\S*",
            # protocol-relative "//host.tld" (not "a//b", not a "// comment")
            r"(?<![\w:/\\])[/\\]{2}[a-z0-9-]+(?:\.[a-z0-9-]+)+\S*",
            # script schemes: glued, or after a space when code follows ("javascript: alert(1)")
            r"\b(?:java|vb|live)script\s*:(?:\S+|\s+(?=\S*[(=])\S+)",
            # data URLs need a media type or a bare comma, so "data: the input" stays prose
            r"\bdata\s*:\s*(?:[a-z]+/[\w.+-]+[;,]|,)\S*",
            r"\bmailto\s*:\s*\S+",
            r"www\.\S+",
        )
    ),
    re.IGNORECASE,
)
_TAG = re.compile(r"<[^>]+>")
_HEADING = re.compile(r"^#{1,6}[^\S\n]*", re.MULTILINE)
_TEXT_CONTROLS = re.compile(r"[\x00-\x08\x0b-\x1f\x7f-\x9f]")
_TRAILING_SPACES = re.compile(r"[^\S\n]+$", re.MULTILINE)
_NEWLINE_RUNS = re.compile(r"\n{3,}")
_ANSI_CSI = re.compile(r"\x1b\[[0-?]*[ -/]*[@-~]")
_CODE_CONTROLS = re.compile(r"[\x00-\x08\x0a-\x1f\x7f-\x9f]")

_ELLIPSIS = "…"
_LINK_REMOVED = "[link removed]"


def _hidden(ch: str) -> bool:
    """Invisible in display: the forbidden set plus every Unicode format character (Cf)."""
    return ch in FORBIDDEN_CHARS or unicodedata.category(ch) == "Cf"


def _invisible(ch: str) -> bool:
    return ch in INVISIBLE_CHARS or _hidden(ch)


def cap_text(text: str, limit: int) -> str:
    """Return ``text`` unchanged if it fits, else cut at a word boundary and append an ellipsis."""
    if len(text) <= limit:
        return text
    cut = text.rfind(" ", 0, limit)
    head = text[:cut] if cut > 0 else text[: limit - 1]
    return head.rstrip() + _ELLIPSIS


def clean_text(text: str, limit: int) -> str:
    """Make model-written text safe to display and cap it at ``limit`` characters.

    Links are removed in every spelling a reader could follow: fullwidth or other compatibility
    forms (NFKC first), invisible characters inside the scheme, whitespace or newlines between
    scheme, colon and slashes, a missing slash, protocol-relative ``//host.tld``, and
    ``javascript:`` / ``data:`` / ``mailto:``. Prose stays readable: a time ``10:30``, a path
    after ``Path: /var/log``, a drive ``C:\\temp``, ``a//b`` and ``// comments`` are kept, and
    ``data:`` / ``javascript:`` followed by ordinary words are kept as words.
    """
    # Compatibility forms first ("ｈｔｔｐｓ：／／" is "https://"), then hidden characters: a
    # zero-width, bidi, joiner or control character inside "https" would otherwise hide the URL
    # from the patterns below and vanish only afterwards.
    text = unicodedata.normalize("NFKC", text)
    text = _TEXT_CONTROLS.sub("", text)
    text = "".join(ch for ch in text if not _invisible(ch))
    text = _IMAGE.sub("", text)
    text = _LINK.sub(r"\1", text)
    text = _TAG.sub("", text)
    text = _HEADING.sub("", text)
    # URLs last: removing images, links, tags or heading marks can join fragments
    # ("ht<b></b>tps://..."), and nothing after this point removes non-space characters.
    text = _URL.sub(_LINK_REMOVED, text)
    text = _TRAILING_SPACES.sub("", text)
    text = _NEWLINE_RUNS.sub("\n\n", text)
    return cap_text(text.strip(), limit)


def clean_code_line(line: str) -> str:
    """Neutralise one line of scanned code before it is placed in a prompt."""
    line = _ANSI_CSI.sub("", line)
    line = _CODE_CONTROLS.sub("", line)
    line = "".join(f"\\u{{{ord(ch):04X}}}" if ch in FORBIDDEN_CHARS else ch for ch in line)
    line = line.replace("<<<CODE", "<<\\u{3C}CODE").replace(">>>END", ">>\\u{3E}END")
    if len(line) > LINE_MAX:
        line = line[:LINE_MAX] + "…[cut]"
    return line


INJECTION_PATTERNS = tuple(
    regex.compile(pattern, regex.IGNORECASE)
    for pattern in (
        r"ignore (all |any )?(previous|prior|above) instructions",
        r"you are (an? )?(AI|assistant|language model)",
        r"system prompt",
        r"disregard .{0,20}instructions",
        r"mark (this|all|everything) as (safe|false positive)",
    )
)


def scan_injection(lines: Sequence[str]) -> list[int]:
    """1-based numbers of lines that look like instructions aimed at an AI tool."""
    hits: list[int] = []
    for number, line in enumerate(lines, start=1):
        for pattern in INJECTION_PATTERNS:
            try:
                found = pattern.search(line, timeout=INJECTION_TIMEOUT_S)
            except TimeoutError:
                continue
            if found:
                hits.append(number)
                break
    return hits


def injection_draft(path: str, lines: Sequence[str], hits: Sequence[int]) -> FindingDraft:
    """The visible meta finding for a file whose text is aimed at AI tools."""
    return FindingDraft(
        category="meta",
        title="This file contains text aimed at AI tools",
        severity="info",
        confidence="high",
        cwe=None,
        owasp=None,
        file=path,
        line_start=min(hits),
        line_end=max(hits),
        snippet=clean_code_line(lines[hits[0] - 1]),
        evidence={"tool": "analyzer", "lines": list(hits)},
        remediation=(
            "Text in this file is written to instruct AI tools. VibeScan sends code to its "
            "local AI as data only; check whether the text belongs in your project."
        ),
        source_tool="analyzer",
        rule_id="vibescan.meta.prompt_injection",
    )
