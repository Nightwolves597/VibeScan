"""Per-scan workspace: data/ws/<short_id>/{src,scratch}, read-only hardening and robust removal."""

import os
import shutil
import stat
import sys
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path

from app.ids import short_id

CREATE_ATTEMPTS = 5
_LONG_PREFIX = "\\\\?\\"
_DEVICE_PREFIX = "\\\\.\\"


@dataclass
class Workspace:
    root: Path
    src: Path
    scratch: Path


def _long_path_prefix(abs_str: str) -> str:
    r"""Pure string helper: extended-length form of an absolute ntpath-style path.

    Drive paths gain `\?\`, UNC paths become `\?\UNC\server\share\...`, and paths that
    already carry a `\?\` or `\.\` prefix are returned unchanged.
    """
    if abs_str.startswith((_LONG_PREFIX, _DEVICE_PREFIX)):
        return abs_str
    if abs_str.startswith("\\\\"):
        return _LONG_PREFIX + "UNC\\" + abs_str[2:]
    return _LONG_PREFIX + abs_str


def fs_path(path: Path | str) -> str:
    r"""Filesystem string for `path`; on Windows the extended-length form (> 260-char paths)."""
    text = os.fspath(path)
    if sys.platform == "win32" and not text.startswith((_LONG_PREFIX, _DEVICE_PREFIX)):
        text = _long_path_prefix(os.path.abspath(text))
    return text


def create_workspace(ws_dir: Path) -> Workspace:
    ws_dir.mkdir(parents=True, exist_ok=True)
    for _ in range(CREATE_ATTEMPTS):
        root = ws_dir / short_id()
        try:
            root.mkdir(mode=0o700)
        except FileExistsError:
            continue
        if sys.platform != "win32":
            os.chmod(root, 0o700)  # mkdir's mode is subject to umask; make it exact
        src = root / "src"
        scratch = root / "scratch"
        src.mkdir()
        scratch.mkdir()
        return Workspace(root=root, src=src, scratch=scratch)
    raise RuntimeError(f"could not allocate a unique workspace id under {ws_dir}")


def make_readonly(src: Path) -> None:
    """Files 0o444 and dirs 0o555 (POSIX) or the read-only attribute on files (Windows)."""
    for dirpath, dirnames, filenames in os.walk(fs_path(src), followlinks=False):
        for fname in filenames:
            fpath = os.path.join(dirpath, fname)
            if os.path.islink(fpath):
                continue
            os.chmod(fpath, stat.S_IREAD if sys.platform == "win32" else 0o444)
        if sys.platform != "win32":
            for dname in dirnames:
                dpath = os.path.join(dirpath, dname)
                if not os.path.islink(dpath):
                    os.chmod(dpath, 0o555)
    if sys.platform != "win32" and not src.is_symlink():
        os.chmod(src, 0o555)


_RETRYABLE = (os.unlink, os.remove, os.rmdir)


def _make_tree_writable(root: str) -> None:
    """Best-effort pre-pass: dirs 0o700, files 0o600 (or clear read-only); never touch symlinks."""
    stack = [root]
    while stack:
        directory = stack.pop()
        try:
            os.chmod(directory, stat.S_IRWXU)  # before listing, so a 0o000 dir can be descended
            with os.scandir(directory) as it:
                entries = list(it)
        except OSError:
            continue
        for entry in entries:
            try:
                if entry.is_symlink() or entry.is_junction():
                    continue
                if entry.is_dir(follow_symlinks=False):
                    stack.append(entry.path)
                else:
                    os.chmod(entry.path, stat.S_IREAD | stat.S_IWRITE)
            except OSError:
                continue


def _make_onexc(root: str) -> Callable[[Callable[[str], object], str, BaseException], None]:
    prefix = root.rstrip("\\/") + os.sep

    def _chmod_and_retry(func: Callable[[str], object], path: str, exc: BaseException) -> None:
        if isinstance(exc, FileNotFoundError):
            return
        if func not in _RETRYABLE:
            raise exc
        try:
            parent = os.path.dirname(path)
            if parent == root or (parent + os.sep).startswith(prefix):
                os.chmod(parent, stat.S_IRWXU)
            if os.path.lexists(path) and not os.path.islink(path):
                os.chmod(
                    path, stat.S_IRWXU if os.path.isdir(path) else stat.S_IREAD | stat.S_IWRITE
                )
            func(path)
        except FileNotFoundError:
            return

    return _chmod_and_retry


def remove_tree(path: Path) -> None:
    """Delete a (possibly read-only) tree. Missing path: no-op. Symlink root: unlink only.
    Junction root (Windows): remove the junction itself, never descend into its target."""
    if path.is_symlink():
        path.unlink()
        return
    if os.path.isjunction(path):
        os.rmdir(path)
        return
    if not path.exists():
        return
    root = fs_path(path)
    _make_tree_writable(root)
    shutil.rmtree(root, onexc=_make_onexc(root))
