"""The analyzer's view of the upload (spec §5.6): every candidate file read once, under caps,
then parsed once (Python, ``pyfacts``) or tokenized once (JS/TS, ``jstok``).

Reads go through a resolved path that must stay under ``src`` and name a regular file, so a
symlink, a directory or a FIFO planted in the upload is never followed or opened. Skips are
counted as ``files_skipped.<reason>`` in the shared counter.
"""

from __future__ import annotations

import os
import stat
from collections import Counter
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass, field
from pathlib import Path

from app.analyzers import limits
from app.analyzers.jstok import TokenStream, tokenize
from app.analyzers.model import ManifestFile
from app.analyzers.pyfacts import ParseFailed, PyModule, parse_module

JS_SUFFIXES = (".js", ".jsx", ".mjs", ".cjs", ".ts", ".tsx")


def _is_py(rel: str) -> bool:
    return rel.lower().endswith(".py")


def _is_js(rel: str) -> bool:
    return rel.lower().endswith(JS_SUFFIXES)


def _is_minified(data: bytes, text: str) -> bool:
    """Over ``MINIFIED_MIN_BYTES`` with a mean line longer than ``MINIFIED_AVG_LINE`` chars."""
    if len(data) <= limits.MINIFIED_MIN_BYTES:
        return False
    return len(text) / (text.count("\n") + 1) > limits.MINIFIED_AVG_LINE


@dataclass
class Corpus:
    src: Path | None
    texts: dict[str, str] = field(default_factory=dict)
    py: dict[str, PyModule] = field(default_factory=dict)
    js: dict[str, TokenStream] = field(default_factory=dict)
    failed: dict[str, str] = field(default_factory=dict)  # rel -> ParseFailed.reason
    truncated: set[str] = field(default_factory=set)
    counter: Counter = field(default_factory=Counter)

    @classmethod
    def from_texts(cls, texts: Mapping[str, str]) -> Corpus:
        """A corpus over in-memory texts, through the same parse path ``build_corpus`` uses."""
        corpus = cls(src=None)
        for rel in sorted(texts):
            corpus._ingest(rel, texts[rel])
        return corpus

    def _ingest(self, rel: str, text: str) -> None:
        text = text.removeprefix("﻿")
        self.texts[rel] = text
        if _is_py(rel):
            parsed = parse_module(rel, text, max_nodes=limits.PY_MAX_NODES)
            if isinstance(parsed, ParseFailed):
                self.failed[rel] = parsed.reason
                return
            self.py[rel] = parsed
            if parsed.truncated:
                self.truncated.add(rel)
        elif _is_js(rel):
            try:
                stream = tokenize(text, max_tokens=limits.JS_MAX_TOKENS)
            except (RecursionError, MemoryError) as exc:  # defensive: the tokenizer is linear
                self.failed[rel] = type(exc).__name__
                return
            self.js[rel] = stream
            if stream.truncated:
                self.truncated.add(rel)

    def under(self, root: str) -> list[str]:
        """Sorted rels of every read file under ``root`` (``"."`` or ``""`` = all)."""
        root = root.strip("/")
        if root in (".", ""):
            return sorted(self.texts)
        prefix = root + "/"
        return sorted(rel for rel in self.texts if rel == root or rel.startswith(prefix))

    def rechecked(self) -> set[str]:
        """Files read fully and parsed or tokenized without error or truncation: the files whose
        old analyzer findings this scan may resolve (contract R50)."""
        return (set(self.py) | set(self.js)) - set(self.failed) - self.truncated


def _read(root: Path, rel: str) -> tuple[str, bytes]:
    """``("ok", bytes)``; ``("too_large", b"")`` past ``ANALYZER_FILE_MAX_BYTES``;
    ``("unreadable", b"")`` when the resolved path leaves ``root``, is not a regular file or
    cannot be read."""
    try:
        path = (root / rel).resolve(strict=True)
        if not path.is_relative_to(root):
            return "unreadable", b""
        info = os.stat(path)
        if not stat.S_ISREG(info.st_mode):
            return "unreadable", b""
        if info.st_size > limits.ANALYZER_FILE_MAX_BYTES:
            return "too_large", b""
        with open(path, "rb") as fh:
            data = fh.read(limits.ANALYZER_FILE_MAX_BYTES + 1)
    except (OSError, RuntimeError, ValueError):  # RuntimeError: a symlink loop on resolve()
        return "unreadable", b""
    if len(data) > limits.ANALYZER_FILE_MAX_BYTES:
        return "too_large", b""
    return "ok", data


def build_corpus(
    src: Path,
    files: Sequence[ManifestFile],
    *,
    stop: Callable[[], bool],
    counter: Counter,
) -> Corpus:
    """Read every analyzer candidate (``limits.is_candidate``) in path order under the §5.6
    caps: past ``ANALYZER_MAX_FILES`` candidates → ``max_files``; a file over
    ``ANALYZER_FILE_MAX_BYTES`` → ``too_large_for_analysis``; a file that would take the total
    past ``ANALYZER_TOTAL_MAX_BYTES`` → ``total_bytes``; JS/TS over ``MINIFIED_MIN_BYTES`` with
    a mean line over ``MINIFIED_AVG_LINE`` → ``minified``. Text is decoded as UTF-8 with
    ``errors="replace"``. ``stop()`` is called before each candidate; once it returns True,
    ``counter["soft_deadline"] = 1`` and the remaining files are left untouched."""
    corpus = Corpus(src=src, counter=counter)
    try:
        root = src.resolve(strict=True)
    except (OSError, RuntimeError):
        return corpus
    candidates = 0
    total = 0
    for rel in sorted({f.rel for f in files}):
        if not limits.is_candidate(rel):
            continue
        if stop():
            counter["soft_deadline"] = 1
            break
        candidates += 1
        if candidates > limits.ANALYZER_MAX_FILES:
            counter["files_skipped.max_files"] += 1
            continue
        status, data = _read(root, rel)
        if status == "unreadable":
            counter["unreadable"] += 1
            continue
        if status == "too_large":
            counter["files_skipped.too_large_for_analysis"] += 1
            continue
        if total + len(data) > limits.ANALYZER_TOTAL_MAX_BYTES:
            counter["files_skipped.total_bytes"] += 1
            continue
        text = data.decode("utf-8", errors="replace")
        if _is_js(rel) and _is_minified(data, text):
            counter["files_skipped.minified"] += 1
            continue
        total += len(data)
        corpus._ingest(rel, text)
    return corpus
