import sys

import pytest

from app.intake.quarantine import (
    QUARANTINE_DIRS,
    QUARANTINE_FILES,
    QUARANTINE_SUFFIX,
    quarantine_scanner_configs,
)
from app.intake.workspace import create_workspace, make_readonly, remove_tree


def _tree(root):
    return sorted(p.relative_to(root).as_posix() for p in root.rglob("*"))


def test_renames_every_control_file_and_dir(tmp_path):
    src = tmp_path / "src"
    (src / "sub").mkdir(parents=True)
    (src / ".semgrep").mkdir()
    (src / ".semgrep" / "rules.yml").write_text("rules: []\n")
    (src / ".semgrepignore").write_text("*\n")
    (src / ".semgrep.yaml").write_text("rules: []\n")
    (src / "bandit.yaml").write_text("skips: [B101]\n")
    (src / "sub" / ".bandit").write_text("[bandit]\nskips: B101\n")
    (src / "app.py").write_text("print(1)\n")
    found = quarantine_scanner_configs(src)
    assert found == [".semgrep", ".semgrep.yaml", ".semgrepignore", "bandit.yaml", "sub/.bandit"]
    assert _tree(src) == [
        ".semgrep" + QUARANTINE_SUFFIX,
        ".semgrep" + QUARANTINE_SUFFIX + "/rules.yml",
        ".semgrep.yaml" + QUARANTINE_SUFFIX,
        ".semgrepignore" + QUARANTINE_SUFFIX,
        "app.py",
        "bandit.yaml" + QUARANTINE_SUFFIX,
        "sub",
        "sub/.bandit" + QUARANTINE_SUFFIX,
    ]
    assert (src / "app.py").read_text() == "print(1)\n"


def test_case_insensitive_match(tmp_path):
    src = tmp_path / "src"
    src.mkdir()
    (src / ".BANDIT").write_text("x")
    (src / ".SemgrepIgnore").write_text("x")
    assert quarantine_scanner_configs(src) == [".BANDIT", ".SemgrepIgnore"]
    assert (src / (".BANDIT" + QUARANTINE_SUFFIX)).exists()


def test_existing_quarantined_name_gets_numbered_suffix(tmp_path):
    src = tmp_path / "src"
    src.mkdir()
    (src / ".bandit").write_text("real")
    (src / (".bandit" + QUARANTINE_SUFFIX)).write_text("decoy")
    assert quarantine_scanner_configs(src) == [".bandit"]
    assert (src / (".bandit" + QUARANTINE_SUFFIX)).read_text() == "decoy"
    assert (src / (".bandit" + QUARANTINE_SUFFIX + ".2")).read_text() == "real"


def test_nothing_to_quarantine(tmp_path):
    src = tmp_path / "src"
    (src / "pkg").mkdir(parents=True)
    (src / "pkg" / "x.py").write_text("x")
    assert quarantine_scanner_configs(src) == []
    assert _tree(src) == ["pkg", "pkg/x.py"]


def test_quarantined_dir_is_not_descended(tmp_path):
    src = tmp_path / "src"
    (src / ".semgrep" / "nested").mkdir(parents=True)
    (src / ".semgrep" / "nested" / ".bandit").write_text("x")
    assert quarantine_scanner_configs(src) == [".semgrep"]
    assert (src / (".semgrep" + QUARANTINE_SUFFIX) / "nested" / ".bandit").exists()


def test_deeply_nested_match_reports_full_relative_path(tmp_path):
    src = tmp_path / "src"
    (src / "a" / "b").mkdir(parents=True)
    (src / "a" / "b" / ".bandit").write_text("x")
    assert quarantine_scanner_configs(src) == ["a/b/.bandit"]
    assert (src / "a" / "b" / (".bandit" + QUARANTINE_SUFFIX)).exists()


@pytest.mark.skipif(sys.platform == "win32", reason="symlink creation needs privileges")
def test_symlinks_are_not_followed(tmp_path):
    outside = tmp_path / "outside"
    outside.mkdir()
    (outside / ".bandit").write_text("outside config")
    src = tmp_path / "src"
    src.mkdir()
    (src / "link").symlink_to(outside, target_is_directory=True)
    assert quarantine_scanner_configs(src) == []
    assert (outside / ".bandit").exists()


def test_quarantine_then_readonly_then_remove(tmp_path):
    ws = create_workspace(tmp_path / "ws")
    (ws.src / ".semgrepignore").write_text("*\n")
    (ws.src / "app.py").write_text("x")
    assert quarantine_scanner_configs(ws.src) == [".semgrepignore"]
    make_readonly(ws.src)
    remove_tree(ws.root)
    assert not ws.root.exists()


def test_contract_constants():
    assert QUARANTINE_FILES == {
        ".semgrepignore",
        ".semgrep.yml",
        ".semgrep.yaml",
        ".bandit",
        "bandit.yaml",
    }
    assert QUARANTINE_DIRS == {".semgrep"}
