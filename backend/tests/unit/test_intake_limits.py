import dataclasses
import sys
import types
from pathlib import PurePosixPath, PureWindowsPath

import pytest

from app.intake.limits import Limits, limits_from_settings


def test_limits_mirror_settings_defaults(settings):
    limits = limits_from_settings(settings)
    if sys.platform == "win32":
        # the win32 path budget depends on the workspace root (a CI runner's temp path is long)
        prefix = len(str(settings.ws_dir / "12345678" / "src"))
        expected_path_chars = max(60, min(240, 259 - prefix - 1))
    else:
        expected_path_chars = 240
    assert limits == Limits(
        max_upload_bytes=200 * 1024 * 1024,
        max_declared_bytes=500 * 1024 * 1024,
        max_entries=20_000,
        max_file_bytes=25 * 1024 * 1024,
        max_ratio=100,
        max_depth=32,
        max_path_chars=expected_path_chars,
    )


def test_limits_are_frozen(settings):
    limits = limits_from_settings(settings)
    with pytest.raises(dataclasses.FrozenInstanceError):
        limits.max_entries = 1  # type: ignore[misc]


def _fake_settings(settings, ws_dir):
    values = {f.name: getattr(settings, f.name) for f in dataclasses.fields(Limits)}
    return types.SimpleNamespace(**values, ws_dir=ws_dir)


def _as_platform(monkeypatch, platform):
    monkeypatch.setattr("app.intake.limits.sys", types.SimpleNamespace(platform=platform))


def test_windows_path_budget_shrinks_with_a_long_workspace_root(settings, monkeypatch):
    _as_platform(monkeypatch, "win32")
    ws_dir = PureWindowsPath("C:/Users/someone/AppData/Local/VibeScan/data/ws")
    prefix = len(str(ws_dir / "12345678" / "src"))
    limits = limits_from_settings(_fake_settings(settings, ws_dir))
    assert limits.max_path_chars == 259 - prefix - 1
    assert prefix + 1 + limits.max_path_chars == 259  # absolute path fits MAX_PATH exactly


def test_windows_path_budget_never_exceeds_the_configured_value(settings, monkeypatch):
    _as_platform(monkeypatch, "win32")
    fake = _fake_settings(settings, PureWindowsPath("C:/vs/ws"))
    fake.max_path_chars = 100  # an operator-configured budget below what MAX_PATH allows
    assert limits_from_settings(fake).max_path_chars == 100


def test_windows_path_budget_has_a_floor(settings, monkeypatch):
    _as_platform(monkeypatch, "win32")
    ws_dir = PureWindowsPath("C:/" + "\\".join(["x" * 40] * 6))
    assert limits_from_settings(_fake_settings(settings, ws_dir)).max_path_chars == 60


def test_non_windows_ignores_the_workspace_root(settings, monkeypatch):
    _as_platform(monkeypatch, "linux")
    ws_dir = PurePosixPath("/" + "/".join(["x" * 40] * 6))
    assert limits_from_settings(_fake_settings(settings, ws_dir)).max_path_chars == 240
