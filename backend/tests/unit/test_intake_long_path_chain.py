"""prewalk -> create_workspace -> extract -> quarantine -> make_readonly -> inventory -> remove."""

import pytest

from app.intake.extract import extract
from app.intake.inventory import build_inventory
from app.intake.limits import Limits
from app.intake.prewalk import prewalk
from app.intake.quarantine import quarantine_scanner_configs
from app.intake.workspace import create_workspace, fs_path, make_readonly, remove_tree
from tests.helpers import make_tar

LIMITS = Limits(
    max_upload_bytes=200 * 1024 * 1024,
    max_declared_bytes=500 * 1024 * 1024,
    max_entries=20_000,
    max_file_bytes=25 * 1024 * 1024,
    max_ratio=100,
    max_depth=32,
    max_path_chars=240,
)
SRC = b"import flask\napp = flask.Flask(__name__)\n"
DEEP = "/".join(["d" * 55] * 4) + "/app.py"  # 230 characters


def test_long_absolute_workspace_survives_the_whole_intake_chain(tmp_path):
    assert len(DEEP) == 230
    ws_dir = tmp_path
    for _ in range(3):
        ws_dir = ws_dir / ("w" * 90)
    ws_dir = ws_dir / "ws"
    try:
        ws = create_workspace(ws_dir)
    except OSError as exc:  # pragma: no cover - a filesystem that refuses long paths
        pytest.skip(f"filesystem refuses long paths: {exc}")
    assert len(str(ws.src / DEEP)) > 500 and len(str(ws.src)) > 300

    archive = make_tar(tmp_path, {DEEP: SRC, ".semgrepignore": b"*\n", "README.md": b"# hi\n"})
    pre = prewalk(archive, "tgz", LIMITS)
    assert DEEP in [e.name for e in pre.entries]
    stats = extract(archive, "tgz", pre, ws.src, LIMITS)
    assert stats.files_written == 3 and stats.files_skipped == 0

    assert quarantine_scanner_configs(ws.src) == [".semgrepignore"]
    make_readonly(ws.src)
    files = {f.rel_path: f for f in build_inventory(ws.src)}
    assert files[DEEP].language == "python" and "flask" in files[DEEP].framework_hints
    assert files[DEEP].skipped_reason is None
    with open(fs_path(ws.src.joinpath(*DEEP.split("/"))), "rb") as fh:
        assert fh.read() == SRC

    remove_tree(ws.root)
    assert not ws.root.exists()
    assert list(ws_dir.iterdir()) == []
