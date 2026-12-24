"""scripts/check_build_stamp.py: recompute the frontend build stamp and compare."""

from __future__ import annotations

import importlib.util
import re
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parents[3]
SCRIPT = REPO_ROOT / "scripts" / "check_build_stamp.py"


def load_module():
    spec = importlib.util.spec_from_file_location("check_build_stamp", SCRIPT)
    assert spec is not None and spec.loader is not None, f"missing {SCRIPT}"
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


@pytest.fixture
def repo(tmp_path: Path) -> Path:
    lib = tmp_path / "frontend" / "lib"
    (lib / "core").mkdir(parents=True)
    (lib / "main.dart").write_bytes(b"void main() {}\n")
    (lib / "core" / "a.dart").write_bytes(b"class A {}\n")
    (tmp_path / "frontend" / "pubspec.lock").write_bytes(b"packages: {}\n")
    (tmp_path / "backend" / "static" / "web").mkdir(parents=True)
    return tmp_path


def test_missing_stamp_fails(repo: Path, capsys):
    mod = load_module()
    assert mod.main(["--repo", str(repo)]) == 1
    assert "build_frontend" in capsys.readouterr().out


def test_write_then_check_passes(repo: Path):
    mod = load_module()
    assert mod.main(["--repo", str(repo), "--write"]) == 0
    stamp = (repo / "backend" / "static" / "web" / ".build-stamp").read_text(encoding="ascii")
    assert re.fullmatch(r"[0-9a-f]{64}\n", stamp)
    assert mod.main(["--repo", str(repo)]) == 0


def test_changed_source_or_lock_is_stale(repo: Path):
    mod = load_module()
    assert mod.main(["--repo", str(repo), "--write"]) == 0
    (repo / "frontend" / "lib" / "core" / "a.dart").write_bytes(b"class B {}\n")
    assert mod.main(["--repo", str(repo)]) == 1
    assert mod.main(["--repo", str(repo), "--write"]) == 0
    (repo / "frontend" / "pubspec.lock").write_bytes(b"packages: {x: 1}\n")
    assert mod.main(["--repo", str(repo)]) == 1


def test_rename_changes_stamp_and_order_is_stable(repo: Path):
    mod = load_module()
    before = mod.compute_stamp(repo / "frontend")
    assert mod.compute_stamp(repo / "frontend") == before
    (repo / "frontend" / "lib" / "core" / "a.dart").rename(
        repo / "frontend" / "lib" / "core" / "b.dart"
    )
    assert mod.compute_stamp(repo / "frontend") != before
    inputs = [
        p.relative_to(repo / "frontend").as_posix() for p in mod.stamp_inputs(repo / "frontend")
    ]
    assert inputs == ["lib/core/b.dart", "lib/main.dart", "pubspec.lock"]


def test_crlf_does_not_change_the_stamp(repo: Path):
    mod = load_module()
    before = mod.compute_stamp(repo / "frontend")
    (repo / "frontend" / "lib" / "main.dart").write_bytes(b"void main() {}\r\n")
    (repo / "frontend" / "pubspec.lock").write_bytes(b"packages: {}\r\n")
    assert mod.compute_stamp(repo / "frontend") == before


def test_missing_frontend_lib_is_a_usage_error(tmp_path: Path, capsys):
    mod = load_module()
    assert mod.main(["--repo", str(tmp_path)]) == 2
    assert "frontend/lib" in capsys.readouterr().out
