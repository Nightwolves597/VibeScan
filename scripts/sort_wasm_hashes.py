#!/usr/bin/env python3
"""Sort the ``wasmHashes`` in a Flutter web build's flutter_bootstrap.js.

Flutter writes them in the order the file system lists the files, which differs between
computers, so two identical builds would not compare equal. Stdlib only. ASCII output only.
"""

from __future__ import annotations

import json
import re
import sys
from pathlib import Path

HASHES = re.compile(rb'("wasmHashes":)(\{[^{}]*\})')


def sort_hashes(data: bytes) -> bytes:
    def ordered(match: re.Match[bytes]) -> bytes:
        text = json.dumps(json.loads(match[2]), sort_keys=True, separators=(",", ":"))
        return match[1] + text.encode("ascii")

    return HASHES.sub(ordered, data)


def main(argv: list[str]) -> int:
    if len(argv) != 1:
        print("usage: sort_wasm_hashes.py <web build folder>")
        return 2
    path = Path(argv[0]) / "flutter_bootstrap.js"
    path.write_bytes(sort_hashes(path.read_bytes()))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
