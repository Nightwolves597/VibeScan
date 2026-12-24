import os
from collections import Counter

import pytest

from app.analyzers import limits
from app.analyzers.corpus import Corpus, build_corpus
from app.analyzers.model import ManifestFile


def write(tmp_path, files: dict[str, bytes]):
    for rel, data in files.items():
        (tmp_path / rel).parent.mkdir(parents=True, exist_ok=True)
        (tmp_path / rel).write_bytes(data)
    return [ManifestFile(rel, None, len(d), []) for rel, d in sorted(files.items())]


def test_caps_and_reasons(tmp_path, monkeypatch):
    monkeypatch.setattr(limits, "ANALYZER_MAX_FILES", 5)  # a, b, bad, big, min; z.ts is the extra
    mf = write(
        tmp_path,
        {
            "a.py": b"x = 1\n",
            "b.js": b"a(1)\n",
            "big.py": b"#" * (513 * 1024),
            "min.js": b"a" * 30_000,
            "bad.py": b"def f(:\n",
            "z.ts": b"b(2)\n",
            "readme.md": b"x",
        },
    )
    c = build_corpus(tmp_path, mf, stop=lambda: False, counter=Counter())
    assert (
        c.counter["files_skipped.too_large_for_analysis"] == 1
        and c.counter["files_skipped.minified"] == 1
    )
    assert c.counter["files_skipped.max_files"] == 1 and "readme.md" not in c.texts
    assert c.failed == {"bad.py": "SyntaxError"} and c.rechecked() == {"a.py", "b.js"}


def test_invalid_utf8_is_read_with_replacement_and_stop_halts(tmp_path):
    mf = write(tmp_path, {"a.py": b"x = '\xff'\n", "b.py": b"y = 2\n"})
    calls = iter([False, True])
    c = build_corpus(tmp_path, mf, stop=lambda: next(calls), counter=Counter())
    assert set(c.py) == {"a.py"} and c.counter["soft_deadline"] == 1


def test_from_texts_parses_both_languages():
    c = Corpus.from_texts({"m.py": "a = 1\n", "s.js": "x()\n", "t.py": "def (:\n"})
    assert set(c.py) == {"m.py"} and set(c.js) == {"s.js"} and set(c.failed) == {"t.py"}


def test_total_bytes_cap_and_config_texts(tmp_path, monkeypatch):
    monkeypatch.setattr(limits, "ANALYZER_TOTAL_MAX_BYTES", 10)
    mf = write(tmp_path, {"a.json": b'{"a": 1}', "b.py": b"x = 12345\n", "c.conf": b"a;"})
    c = build_corpus(tmp_path, mf, stop=lambda: False, counter=Counter())
    assert set(c.texts) == {"a.json", "c.conf"} and c.counter["files_skipped.total_bytes"] == 1
    assert c.py == {} and c.rechecked() == set()


def test_big_but_not_minified_js_is_read(tmp_path):
    mf = write(tmp_path, {"app.js": b"a(1);\n" * 5000})
    c = build_corpus(tmp_path, mf, stop=lambda: False, counter=Counter())
    assert set(c.js) == {"app.js"} and c.counter["files_skipped.minified"] == 0


def test_truncated_modules_are_not_rechecked(monkeypatch):
    monkeypatch.setattr(limits, "JS_MAX_TOKENS", 3)
    c = Corpus.from_texts({"s.js": "a(1, 2, 3)\n", "ok.js": "a\n"})
    assert c.truncated == {"s.js"} and c.rechecked() == {"ok.js"}


def test_bom_is_dropped_and_under_filters_by_root():
    c = Corpus.from_texts({"a/m.py": "\ufeffx = 1\n", "ab/n.py": "y = 2\n"})
    assert set(c.py) == {"a/m.py", "ab/n.py"} and c.failed == {}
    assert c.under("a") == ["a/m.py"] and c.under(".") == ["a/m.py", "ab/n.py"]
    assert c.under("a/") == ["a/m.py"] and c.under("") == ["a/m.py", "ab/n.py"]


@pytest.mark.skipif(os.name == "nt", reason="symlinks need privileges on Windows")
def test_paths_that_escape_src_or_are_not_files_are_never_read(tmp_path):
    src = tmp_path / "src"
    src.mkdir()
    (tmp_path / "secret.py").write_text("token = 1\n")
    (src / "link.py").symlink_to(tmp_path / "secret.py")
    (src / "dir.py").mkdir()
    os.mkfifo(src / "fifo.py")
    mf = [
        ManifestFile(rel, None, 0, []) for rel in ("../secret.py", "dir.py", "fifo.py", "link.py")
    ]
    c = build_corpus(src, mf, stop=lambda: False, counter=Counter())
    assert c.texts == {} and c.counter["unreadable"] == 4
