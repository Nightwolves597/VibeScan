#!/usr/bin/env python3
"""Verify (or write) backend/static/web/.build-stamp.

The stamp is sha256 over every file under frontend/lib/** plus frontend/pubspec.lock
(paths sorted, CRLF normalised to LF so Windows checkouts hash like CI). CI runs
`python3 -I scripts/check_build_stamp.py` and fails when the committed Flutter
bundle is older than the Dart sources. Stdlib only. ASCII output only.
"""

from __future__ import annotations

import argparse
import hashlib
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
STAMP_NAME = ".build-stamp"


def _normalised(data: bytes) -> bytes:
    return data.replace(b"\r\n", b"\n")


def stamp_inputs(frontend_dir: Path) -> list[Path]:
    lib = frontend_dir / "lib"
    files = [p for p in lib.rglob("*") if not p.is_symlink() and p.is_file()]
    files.sort(key=lambda p: p.relative_to(frontend_dir).as_posix())
    lock = frontend_dir / "pubspec.lock"
    if lock.is_file():
        files.append(lock)
    return files


def compute_stamp(frontend_dir: Path) -> str:
    digest = hashlib.sha256()
    for path in stamp_inputs(frontend_dir):
        rel = path.relative_to(frontend_dir).as_posix().encode("utf-8")
        digest.update(rel + b"\0")
        digest.update(_normalised(path.read_bytes()) + b"\0")
    return digest.hexdigest()


def read_stamp(stamp_path: Path) -> str | None:
    if not stamp_path.is_file():
        return None
    text = stamp_path.read_text(encoding="ascii", errors="replace").strip()
    return text or None


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Check or write the frontend build stamp.")
    parser.add_argument(
        "--repo", type=Path, default=REPO_ROOT, help="repository root (default: auto)"
    )
    parser.add_argument(
        "--write", action="store_true", help="write the stamp instead of checking it"
    )
    args = parser.parse_args(argv)

    repo = args.repo.resolve()
    frontend = repo / "frontend"
    stamp_path = repo / "backend" / "static" / "web" / STAMP_NAME
    if not (frontend / "lib").is_dir():
        print(f"ERROR: {frontend / 'lib'} not found (expected frontend/lib under {repo})")
        return 2

    expected = compute_stamp(frontend)
    if args.write:
        stamp_path.parent.mkdir(parents=True, exist_ok=True)
        stamp_path.write_text(expected + "\n", encoding="ascii")
        print(f"wrote {stamp_path.relative_to(repo).as_posix()} = {expected}")
        return 0

    actual = read_stamp(stamp_path)
    if actual == expected:
        print(f"OK: build stamp matches ({expected[:12]}...)")
        return 0
    print("ERROR: backend/static/web is stale - the Flutter sources changed after the last build.")
    print(f"  expected {expected}")
    print(f"  stamp    {actual or '(missing)'}")
    print("  Run scripts/build_frontend.sh (macOS/Linux) or scripts/build_frontend.ps1 (Windows)")
    print("  and commit backend/static/web/ including .build-stamp.")
    return 1


if __name__ == "__main__":
    sys.exit(main())
