"""The README quick start is the only documentation the target user reads; pin the load-bearing strings."""

from __future__ import annotations

from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[3]
README = REPO_ROOT / "README.md"


def test_readme_quick_start_is_final_and_names_the_launchers():
    text = README.read_text(encoding="utf-8")
    assert "## Quick start" in text
    assert "coming with the first release" not in text
    for needle in (
        "setup.cmd",
        "run.cmd",
        "./setup.sh",
        "./run.sh",
        "Unblock",
        "C:\\Users\\<you>\\vibescan",
        "Homebrew",
        "setup.log",
        "Run setup.cmd again",
        "8000",
        "11434",
        "VibeScan.lnk",
        "scripts/doctor.py",
        "--skip-model",
        "-SkipModel",
        "data/",
    ):
        assert needle in text, needle


def test_readme_quick_start_has_troubleshooting_table():
    text = README.read_text(encoding="utf-8")
    assert "## Troubleshooting" in text
    assert "| Symptom |" in text
    assert text.index("## Quick start") < text.index("## Troubleshooting") < text.index("## Safety")


def test_readme_documents_extract_all_nesting_uninstall_and_linux_ollama():
    text = README.read_text(encoding="utf-8")
    for needle in (
        "vibescan-main\\vibescan-main",
        "%LOCALAPPDATA%\\uv",
        "%APPDATA%\\uv",
        "VibeScan.lnk",
        "user PATH",
        "install.sh",
        "sudo",
        "systemd",
        "also the downloaded model",
        "Close VibeScan first",
        "15 GB",
    ):
        assert needle in text, needle
    assert "brew services start ollama" not in text
