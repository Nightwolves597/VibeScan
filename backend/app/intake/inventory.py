"""Inventory of the extracted tree: language, size, line count, skip reason, framework hints.

Runs after `make_readonly` over `Workspace.src`. Files are only ever opened read-only as bytes;
nothing is imported, parsed as code or executed. Framework hints are byte-level regex/substring
checks on the first `HINT_SCAN_BYTES` of a file (`package.json` is parsed as JSON, never
evaluated). Files containing a NUL byte in their first `HEAD_BYTES` are reported as binary, which
includes UTF-16/UTF-32 text: such files are skipped rather than decoded.
"""

import json
import os
import re
import stat
from dataclasses import dataclass
from pathlib import Path

from app.intake.workspace import fs_path

LANGUAGE_BY_EXT = {
    ".py": "python", ".js": "javascript", ".mjs": "javascript", ".cjs": "javascript",
    ".ts": "typescript", ".tsx": "typescript", ".jsx": "javascript", ".php": "php", ".rb": "ruby",
    ".go": "go", ".java": "java", ".kt": "kotlin", ".dart": "dart", ".yml": "yaml",
    ".yaml": "yaml", ".json": "json", ".html": "html", ".svg": "svg", ".sql": "sql",
    ".sh": "shell", ".ps1": "powershell", ".toml": "toml", ".env": "dotenv", ".ini": "ini",
    ".cfg": "ini", ".md": "markdown", ".txt": "text",
}  # fmt: skip
LANGUAGE_BY_NAME = {"dockerfile": "dockerfile", "makefile": "make", "procfile": "procfile"}
HEAD_BYTES = 8192
MAX_INVENTORY_FILE_BYTES = 1024 * 1024
HINT_SCAN_BYTES = 64 * 1024
READ_CHUNK_BYTES = 64 * 1024
PYTHON_MANIFESTS = {"requirements.txt", "pyproject.toml", "pipfile"}

_SHEBANG_LANGS = (("python", "python"), ("node", "javascript"), ("bash", "shell"), ("sh", "shell"))
# Anchored patterns use `[ \t]` rather than `\s`: under re.M `\s` also matches newlines, so a
# whitespace-heavy file would make `^\s*` quadratic.
_PY_IMPORT = {
    "flask": re.compile(r"^[ \t]*(?:from[ \t]+flask(?:\.|[ \t])|import[ \t]+flask\b)", re.M),
    "fastapi": re.compile(r"^[ \t]*(?:from[ \t]+fastapi(?:\.|[ \t])|import[ \t]+fastapi\b)", re.M),
    "django": re.compile(r"^[ \t]*(?:from[ \t]+django(?:\.|[ \t])|import[ \t]+django\b)", re.M),
}
_JS_EXPRESS = re.compile(r"""require\(\s*['"]express['"]\s*\)|from\s+['"]express['"]""")
_JS_NEXT = re.compile(
    r"""from\s+['"]next(?:/[\w./-]*)?['"]|require\(\s*['"]next(?:/[\w./-]*)?['"]\s*\)"""
)
_PY_MANIFEST = re.compile(r"""^[ \t]*["']?(flask|fastapi|django)(?![\w.-])""", re.I | re.M)


@dataclass
class FileInfo:
    rel_path: str
    language: str | None
    framework_hints: list[str]
    size_bytes: int
    line_count: int
    skipped_reason: str | None


def _language_for(name: str, head: bytes) -> str | None:
    lower = name.lower()
    if lower.startswith(".env"):
        return "dotenv"
    if lower in LANGUAGE_BY_NAME:
        return LANGUAGE_BY_NAME[lower]
    ext = Path(lower).suffix
    if ext in LANGUAGE_BY_EXT:
        return LANGUAGE_BY_EXT[ext]
    if head.startswith(b"#!"):
        first = head.split(b"\n", 1)[0].decode("ascii", "replace").lower()
        for needle, lang in _SHEBANG_LANGS:
            if re.search(rf"\b{needle}\d*(?:\.\d+)?\b", first):
                return lang
    return None


def _package_json_hints(data: bytes) -> set[str]:
    try:
        doc = json.loads(data)
    except (ValueError, RecursionError):  # malformed, bad UTF-8, or pathologically nested
        return set()
    deps: set[str] = set()
    if isinstance(doc, dict):
        for key in ("dependencies", "devDependencies"):
            section = doc.get(key)
            if isinstance(section, dict):
                deps.update(section)
    hints = set()
    if "express" in deps:
        hints.add("express")
    if "next" in deps:
        hints.add("nextjs")
    if "@sveltejs/kit" in deps:
        hints.add("sveltekit")
    if "nuxt" in deps:
        hints.add("nuxt")
    return hints


def _hints_for(name: str, language: str | None, data: bytes) -> list[str]:
    """Hints from `data` (the whole file, at most MAX_INVENTORY_FILE_BYTES)."""
    lower = name.lower()
    if lower == "package.json":
        return sorted(_package_json_hints(data))
    text = data[:HINT_SCAN_BYTES].decode("utf-8", "replace")
    hints: set[str] = set()
    if language == "python":
        hints.update(hint for hint, rx in _PY_IMPORT.items() if rx.search(text))
        if lower == "manage.py" or (lower == "settings.py" and "INSTALLED_APPS" in text):
            hints.add("django")
    elif language in ("javascript", "typescript"):
        if _JS_EXPRESS.search(text):
            hints.add("express")
        if _JS_NEXT.search(text):
            hints.add("nextjs")
    elif lower in PYTHON_MANIFESTS:
        hints.update(match.lower() for match in _PY_MANIFEST.findall(text))
    return sorted(hints)


def _inspect(full: str, rel_path: str, size: int) -> FileInfo:
    name = rel_path.rsplit("/", 1)[-1]
    with open(full, "rb") as fh:
        head = fh.read(HEAD_BYTES)
        language = _language_for(name, head)
        if size > MAX_INVENTORY_FILE_BYTES:
            return FileInfo(rel_path, language, [], size, 0, "too_large")
        if b"\x00" in head:
            return FileInfo(rel_path, language, [], size, 0, "binary")
        # Count newlines chunk by chunk; only keep what hint detection needs (package.json is
        # parsed whole, bounded by MAX_INVENTORY_FILE_BYTES).
        keep = MAX_INVENTORY_FILE_BYTES if name.lower() == "package.json" else HINT_SCAN_BYTES
        kept = bytearray(head[:keep])
        newlines = head.count(b"\n")
        last = head[-1:]
        while chunk := fh.read(READ_CHUNK_BYTES):
            newlines += chunk.count(b"\n")
            last = chunk[-1:]
            if len(kept) < keep:
                kept += chunk[: keep - len(kept)]
    line_count = newlines + (1 if last and last != b"\n" else 0)
    return FileInfo(
        rel_path, language, _hints_for(name, language, bytes(kept)), size, line_count, None
    )


def _unreadable(rel_path: str, size: int, reason: str) -> FileInfo:
    language = _language_for(rel_path.rsplit("/", 1)[-1], b"") if reason == "unreadable" else None
    return FileInfo(rel_path, language, [], size, 0, reason)


def build_inventory(src: Path) -> list[FileInfo]:
    """Inventory every regular file under `src`.

    Unreadable files and directories do not abort the walk: they appear as rows with
    `skipped_reason` "unreadable" / "unreadable_dir".
    """
    root = fs_path(src)
    infos: list[FileInfo] = []

    def on_walk_error(err: OSError) -> None:
        if err.filename is not None:
            rel = os.path.relpath(os.fsdecode(err.filename), root).replace(os.sep, "/")
            infos.append(_unreadable(rel, 0, "unreadable_dir"))

    for dirpath, dirnames, filenames in os.walk(root, onerror=on_walk_error, followlinks=False):
        dirnames.sort()
        for fname in sorted(filenames):
            full = os.path.join(dirpath, fname)
            rel_path = os.path.relpath(full, root).replace(os.sep, "/")
            try:
                st = os.lstat(full)
                if not stat.S_ISREG(st.st_mode):  # symlinks, FIFOs, sockets, devices: not opened
                    continue
                infos.append(_inspect(full, rel_path, st.st_size))
            except OSError:
                infos.append(_unreadable(rel_path, 0, "unreadable"))
    infos.sort(key=lambda info: info.rel_path)
    return infos


def project_framework_hints(files: list[FileInfo]) -> list[str]:
    return sorted({hint for info in files for hint in info.framework_hints})
