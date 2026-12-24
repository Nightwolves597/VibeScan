"""The hardened child: ``python -I -m app.analyzers <manifest.json> <out.json>`` (spec §7.1).

Reads the parent's manifest, runs ``analyze`` in one thread with a deep recursion limit and a
large stack, and writes the document atomically (``<out>.tmp`` then ``os.replace``). Any error
prints its traceback to stderr, writes nothing and exits 1.
"""

from __future__ import annotations

import json
import os
import sys
import threading
import traceback
from collections.abc import Sequence
from pathlib import Path

from app.analyzers.analyze import analyze
from app.analyzers.limits import RECURSION_LIMIT, THREAD_STACK_BYTES
from app.analyzers.model import AnalyzerOutput, Manifest
from app.analyzers.remediation import render_title, rule_cwe


def _document(out: AnalyzerOutput) -> dict:
    doc = out.to_json()
    for raw, item in zip(out.findings, doc["findings"], strict=True):
        item["title"] = render_title(raw.rule_id, raw.slots, raw.variant)
        item["cwe"] = rule_cwe(raw.rule_id, raw.variant)
    return doc


def _run(manifest_path: Path, out_path: Path) -> None:
    manifest = Manifest.from_json(json.loads(manifest_path.read_text(encoding="utf-8")))
    result: list[AnalyzerOutput] = []
    errors: list[BaseException] = []

    def work() -> None:
        try:
            result.append(analyze(Path(manifest.src), manifest))
        except BaseException as exc:  # re-raised on the main thread below
            errors.append(exc)

    # Restored afterwards so an in-process caller (a test) keeps its own settings.
    old_limit = sys.getrecursionlimit()
    old_stack = threading.stack_size(THREAD_STACK_BYTES)
    sys.setrecursionlimit(RECURSION_LIMIT)
    try:
        thread = threading.Thread(target=work, name="analyzer")
        thread.start()
        thread.join()
    finally:
        sys.setrecursionlimit(old_limit)
        threading.stack_size(old_stack)
    if errors:
        raise errors[0]
    text = json.dumps(_document(result[0]))
    tmp = out_path.with_name(out_path.name + ".tmp")
    try:
        tmp.write_text(text, encoding="utf-8")
        os.replace(tmp, out_path)
    finally:
        tmp.unlink(missing_ok=True)


def main(argv: Sequence[str] | None = None) -> int:
    args = list(sys.argv[1:] if argv is None else argv)
    if len(args) != 2:
        print("usage: python -I -m app.analyzers <manifest.json> <out.json>", file=sys.stderr)
        return 1
    try:
        _run(Path(args[0]), Path(args[1]))
    except BaseException:  # every failure: traceback on stderr, nothing written, exit 1
        traceback.print_exc(file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
