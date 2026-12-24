import os
import stat
import sys

import pytest

from app.intake import workspace as ws_mod
from app.intake.workspace import (
    Workspace,
    _long_path_prefix,
    create_workspace,
    fs_path,
    make_readonly,
    remove_tree,
)

IS_WIN = sys.platform == "win32"
IS_ROOT = (not IS_WIN) and os.geteuid() == 0


def _populate(src):
    (src / "pkg" / "sub").mkdir(parents=True)
    (src / "app.py").write_bytes(b"print(1)\n")
    (src / "pkg" / "__init__.py").write_bytes(b"")
    (src / "pkg" / "sub" / "deep.py").write_bytes(b"x = 1\n")


def test_create_workspace_layout(tmp_path):
    ws = create_workspace(tmp_path / "ws")
    assert isinstance(ws, Workspace)
    assert ws.root.parent == tmp_path / "ws"
    assert len(ws.root.name) == 8 and all(c in "0123456789abcdef" for c in ws.root.name)
    assert ws.src == ws.root / "src" and ws.src.is_dir()
    assert ws.scratch == ws.root / "scratch" and ws.scratch.is_dir()
    other = create_workspace(tmp_path / "ws")
    assert other.root != ws.root


def test_create_workspace_retries_on_id_collision(tmp_path, monkeypatch):
    ids = iter(["aaaaaaaa", "aaaaaaaa", "bbbbbbbb"])
    monkeypatch.setattr(ws_mod, "short_id", lambda: next(ids))
    first = create_workspace(tmp_path / "ws")
    second = create_workspace(tmp_path / "ws")
    assert first.root.name == "aaaaaaaa" and second.root.name == "bbbbbbbb"


def test_create_workspace_gives_up_after_attempts(tmp_path, monkeypatch):
    monkeypatch.setattr(ws_mod, "short_id", lambda: "cccccccc")
    create_workspace(tmp_path / "ws")
    with pytest.raises(RuntimeError):
        create_workspace(tmp_path / "ws")


@pytest.mark.skipif(IS_WIN, reason="POSIX permission bits")
def test_root_is_private_on_posix(tmp_path):
    ws = create_workspace(tmp_path / "ws")
    assert stat.S_IMODE(ws.root.stat().st_mode) == 0o700


def test_non_ascii_workspace_path(tmp_path):
    ws = create_workspace(tmp_path / "wörk späce" / "ws")
    _populate(ws.src)
    make_readonly(ws.src)
    assert (ws.src / "pkg" / "sub" / "deep.py").read_bytes() == b"x = 1\n"
    remove_tree(ws.root)
    assert not ws.root.exists()


@pytest.mark.skipif(IS_WIN or IS_ROOT, reason="POSIX non-root: read-only must block writes")
def test_make_readonly_blocks_writes_on_posix(tmp_path):
    ws = create_workspace(tmp_path / "ws")
    _populate(ws.src)
    make_readonly(ws.src)
    assert stat.S_IMODE((ws.src / "app.py").stat().st_mode) == 0o444
    assert stat.S_IMODE((ws.src / "pkg").stat().st_mode) == 0o555
    assert stat.S_IMODE(ws.src.stat().st_mode) == 0o555
    with pytest.raises(PermissionError):
        (ws.src / "app.py").write_bytes(b"tampered")
    with pytest.raises(PermissionError):
        (ws.src / "pkg" / "new.py").write_bytes(b"new")
    assert stat.S_IMODE(ws.scratch.stat().st_mode) != 0o555  # scratch stays writable


@pytest.mark.skipif(not IS_WIN, reason="Windows read-only attribute")
def test_make_readonly_sets_readonly_attribute_on_windows(tmp_path):
    ws = create_workspace(tmp_path / "ws")
    _populate(ws.src)
    make_readonly(ws.src)
    assert not (ws.src / "app.py").stat().st_mode & stat.S_IWRITE
    with pytest.raises(PermissionError):
        (ws.src / "app.py").write_bytes(b"tampered")


def test_remove_tree_after_make_readonly_succeeds(tmp_path):
    ws = create_workspace(tmp_path / "ws")
    _populate(ws.src)
    make_readonly(ws.src)
    remove_tree(ws.root)
    assert not ws.root.exists()


def test_remove_tree_missing_path_is_noop(tmp_path):
    before = sorted(tmp_path.iterdir())
    assert remove_tree(tmp_path / "does-not-exist") is None
    assert remove_tree(tmp_path / "no-parent" / "does-not-exist") is None
    assert sorted(tmp_path.iterdir()) == before


@pytest.mark.skipif(IS_WIN or IS_ROOT, reason="POSIX non-root: unreadable dir semantics")
def test_remove_tree_handles_unreadable_directory(tmp_path):
    ws = create_workspace(tmp_path / "ws")
    _populate(ws.src)
    locked = ws.src / "pkg" / "locked"
    locked.mkdir()
    (locked / "inner.py").write_bytes(b"y = 2\n")
    make_readonly(ws.src)
    locked.chmod(0o000)
    try:
        remove_tree(ws.root)
    finally:
        if locked.exists():
            locked.chmod(0o700)
    assert not ws.root.exists()


@pytest.mark.skipif(IS_WIN, reason="POSIX permission bits")
def test_remove_tree_does_not_chmod_parent_of_root(tmp_path):
    ws = create_workspace(tmp_path / "ws")
    _populate(ws.src)
    make_readonly(ws.src)
    parent = tmp_path / "ws"
    parent.chmod(0o750)
    try:
        remove_tree(ws.root)
        assert not ws.root.exists()
        assert stat.S_IMODE(parent.stat().st_mode) == 0o750
    finally:
        parent.chmod(0o700)


@pytest.mark.skipif(IS_WIN, reason="POSIX permission bits")
def test_remove_tree_read_only_root_leaves_parent_mode_unchanged(tmp_path):
    root = tmp_path / "readonly-root"
    (root / "d").mkdir(parents=True)
    (root / "d" / "f").write_bytes(b"x")
    make_readonly(root)
    parent_mode = stat.S_IMODE(tmp_path.stat().st_mode)
    remove_tree(root)
    assert not root.exists()
    assert stat.S_IMODE(tmp_path.stat().st_mode) == parent_mode


@pytest.mark.skipif(IS_WIN, reason="symlink creation needs privileges on Windows")
def test_make_readonly_and_remove_tree_never_follow_symlinks(tmp_path):
    outside = tmp_path / "outside"
    outside.mkdir()
    victim = outside / "victim.py"
    victim.write_bytes(b"keep me writable")
    victim_mode = stat.S_IMODE(victim.stat().st_mode)
    outside_mode = stat.S_IMODE(outside.stat().st_mode)
    ws = create_workspace(tmp_path / "ws")
    _populate(ws.src)
    (ws.src / "link_dir").symlink_to(outside, target_is_directory=True)
    (ws.src / "link_file").symlink_to(victim)
    make_readonly(ws.src)
    assert stat.S_IMODE(victim.stat().st_mode) == victim_mode
    assert stat.S_IMODE(outside.stat().st_mode) == outside_mode
    remove_tree(ws.root)
    assert not ws.root.exists()
    assert victim.exists() and outside.is_dir()
    assert stat.S_IMODE(victim.stat().st_mode) == victim_mode
    assert stat.S_IMODE(outside.stat().st_mode) == outside_mode


@pytest.mark.skipif(IS_WIN, reason="symlink creation needs privileges on Windows")
def test_remove_tree_on_symlink_root_unlinks_only(tmp_path):
    outside = tmp_path / "outside"
    outside.mkdir()
    (outside / "f").write_bytes(b"x")
    link = tmp_path / "link"
    link.symlink_to(outside, target_is_directory=True)
    remove_tree(link)
    assert not link.exists() and not link.is_symlink()
    assert (outside / "f").exists()


def test_fs_path_shape(tmp_path):
    text = fs_path(tmp_path / "a")
    if IS_WIN:
        assert text.startswith("\\\\?\\") and text.endswith("a")
        assert fs_path(tmp_path / "a").count("\\\\?\\") == 1
    else:
        assert text == str(tmp_path / "a")


def test_long_path_prefix_drive_path():
    assert _long_path_prefix("C:\\data\\ws\\a") == "\\\\?\\C:\\data\\ws\\a"


def test_long_path_prefix_unc_path():
    assert _long_path_prefix("\\\\server\\share\\x") == "\\\\?\\UNC\\server\\share\\x"


def test_long_path_prefix_already_prefixed_is_unchanged():
    for already in ("\\\\?\\C:\\data\\a", "\\\\?\\UNC\\server\\share\\x"):
        assert _long_path_prefix(already) == already


def test_long_path_prefix_device_path_is_unchanged():
    assert _long_path_prefix("\\\\.\\pipe\\name") == "\\\\.\\pipe\\name"


def test_fs_path_is_idempotent(tmp_path):
    once = fs_path(tmp_path / "a")
    assert fs_path(once) == once
