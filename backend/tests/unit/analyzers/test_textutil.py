from collections import Counter

import regex

from app.analyzers.limits import is_candidate
from app.analyzers.textutil import LineIndex, rx_finditer, rx_search, strip_controls

# Catastrophic on a long run of "a" followed by "!": the engine backtracks for far longer
# than the tiny timeouts used below.
EVIL = regex.compile(r"(?:(?:a|aa)+)+(?:x|y)$")
SLOW_TEXT = "a" * 5000 + "!"


def test_strip_controls_replaces_then_cuts():
    assert strip_controls("a\x00b\x1f\x7fc\td", 100) == "a?b??c?d"
    assert strip_controls("abcdef", 3) == "abc"


def test_regex_timeouts_are_counted_not_raised():
    counter: Counter = Counter()
    assert rx_search(EVIL, SLOW_TEXT, counter, timeout=0.01) is None
    assert rx_finditer(EVIL, SLOW_TEXT, counter, timeout=0.01) == []
    assert counter["regex_timeouts"] == 2
    found = rx_finditer(regex.compile(r"\d+"), "a1 b22 c333", counter)
    assert [m.group() for m in found] == ["1", "22", "333"]
    assert rx_search(regex.compile("b"), "abc", counter).start() == 1
    assert counter["regex_timeouts"] == 2


def test_line_index_is_one_based():
    idx = LineIndex("ab\ncd\n\nef")
    assert [idx.line_of(o) for o in (0, 2, 3, 5, 6, 7, 8)] == [1, 1, 2, 2, 3, 4, 4]
    assert LineIndex("").line_of(0) == 1


def test_candidate_files():
    for rel in (
        "app.py",
        "src/routes/+server.ts",
        "nginx/site.conf",
        "infra/main.tf",
        ".env",
        "deploy/.env.production",
        "Caddyfile",
        "edge/Caddyfile.prod",
        "svelte.config.js",
        "web/nuxt.config.ts",
        "Settings.JSON",
    ):
        assert is_candidate(rel), rel
    for rel in ("README.md", "main.go", "Dockerfile", "src/app.svelte", "env.txt", "dir/"):
        assert not is_candidate(rel), rel
