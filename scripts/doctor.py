#!/usr/bin/env python3
# scripts/doctor.py
"""Print what VibeScan setup produced and whether the tools run. Standard library only.

Usage: doctor.py [--check-tools] [--check-egress] [--data-dir PATH] [--url http://127.0.0.1:11434]

Default: print versions of python (backend venv), uv, bandit, semgrep and ollama, the data dir,
data/capabilities.json, .setup-done and data/settings.seed.json. On Windows it also reports
whether LongPathsEnabled is set.
--check-tools: additionally exit 1 when Bandit does not run from backend/.venv or
data/capabilities.json is missing or says Bandit is unavailable. Semgrep being unavailable is a
warning only.
--check-egress: run scripts/smoke_test.py --check-egress with the backend venv's python (a full
smoke scan whose scanner children may only reach a loopback proxy sink) and exit with its code.
"""

from __future__ import annotations

import argparse
import json
import os
import shutil
import subprocess
import sys
import urllib.error
import urllib.request
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
SMOKE_SCRIPT = REPO_ROOT / "scripts" / "smoke_test.py"
DEFAULT_URL = "http://127.0.0.1:11434"
# `python -m semgrep` is deprecated in Semgrep 1.181 (prints a notice, exits 2).
SEMGREP_ENTRYPOINT = "from semgrep.console_scripts.entrypoint import main; main()"
# Every call goes to 127.0.0.1 / localhost: an empty ProxyHandler bypasses system, registry and
# environment proxies (HTTP_PROXY and friends), which would otherwise swallow loopback traffic.
_OPENER = urllib.request.build_opener(urllib.request.ProxyHandler({}))


def default_data_dir() -> Path:
    override = os.environ.get("VIBESCAN_DATA_DIR")
    return Path(override) if override else REPO_ROOT / "data"


def venv_python(repo_root: Path = REPO_ROOT) -> Path:
    if sys.platform == "win32":
        candidate = repo_root / "backend" / ".venv" / "Scripts" / "python.exe"
    else:
        candidate = repo_root / "backend" / ".venv" / "bin" / "python"
    return candidate if candidate.exists() else Path(sys.executable)


def run_version(argv: list[str], timeout: float = 60.0) -> str | None:
    """First non-empty output line of a successful `<tool> --version`, else None."""
    try:
        proc = subprocess.run(argv, capture_output=True, text=True, timeout=timeout, check=False)
    except (OSError, subprocess.TimeoutExpired):
        return None
    if proc.returncode != 0:
        return None
    for line in (proc.stdout + "\n" + proc.stderr).splitlines():
        if line.strip():
            return line.strip()
    return None


def ollama_version(url: str, repo_root: Path = REPO_ROOT) -> str | None:
    try:
        with _OPENER.open(f"{url}/api/version", timeout=3) as resp:
            doc = json.loads(resp.read())
            version = doc.get("version") if isinstance(doc, dict) else None
            if version:
                return str(version)
    except (urllib.error.URLError, OSError, TimeoutError, ValueError):
        pass
    candidates: list[str] = []
    exe_name = "ollama.exe" if sys.platform == "win32" else "ollama"
    standalone = repo_root / ".tools" / "ollama" / exe_name
    if standalone.exists():
        candidates.append(str(standalone))
    found = shutil.which("ollama")
    if found:
        candidates.append(found)
    for exe in candidates:
        token = _cli_version_token(exe)
        if token:
            return token + " (installed, not running)"
    return None


def _cli_version_token(exe: str) -> str | None:
    """Version from `ollama --version`, which may print a 'could not connect' warning first."""
    try:
        proc = subprocess.run(
            [exe, "--version"], capture_output=True, text=True, timeout=15, check=False
        )
    except (OSError, subprocess.TimeoutExpired):
        return None
    if proc.returncode != 0:
        return None
    for line in (proc.stdout + "\n" + proc.stderr).splitlines():
        if "version is" in line:
            tokens = line.split("version is", 1)[1].split()
            if tokens:
                return tokens[0]
    return None


def read_json(path: Path) -> object | None:
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None


def long_paths_enabled() -> bool | None:
    """Windows LongPathsEnabled registry flag; None on other platforms or when unreadable."""
    if sys.platform != "win32":
        return None
    try:
        import winreg

        with winreg.OpenKey(
            winreg.HKEY_LOCAL_MACHINE, r"SYSTEM\CurrentControlSet\Control\FileSystem"
        ) as key:
            value, _kind = winreg.QueryValueEx(key, "LongPathsEnabled")
        return int(value) == 1
    except (OSError, ImportError, ValueError):
        return False


def collect(data_dir: Path, url: str, repo_root: Path = REPO_ROOT) -> dict:
    py = venv_python(repo_root)
    uv = shutil.which("uv")
    bandit = run_version([str(py), "-X", "utf8", "-I", "-m", "bandit", "--version"])
    if bandit and bandit.startswith("__main__.py"):
        bandit = "bandit" + bandit[len("__main__.py") :]
    return {
        "python": run_version([str(py), "--version"]),
        "python_path": str(py),
        "uv": run_version([uv, "--version"]) if uv else None,
        "bandit": bandit,
        "semgrep": run_version(
            [
                str(py),
                "-X",
                "utf8",
                "-I",
                "-c",
                SEMGREP_ENTRYPOINT,
                "--version",
                "--disable-version-check",
                "--metrics=off",
            ]
        ),
        "ollama": ollama_version(url, repo_root),
        "ollama_url": url,
        "data_dir": str(data_dir),
        "long_paths": long_paths_enabled(),
        "capabilities": read_json(data_dir / "capabilities.json"),
        "setup_done": read_json(repo_root / ".setup-done"),
        "settings_seed": read_json(data_dir / "settings.seed.json"),
    }


def check_egress(repo_root: Path = REPO_ROOT) -> int:
    """Exit code of the smoke script's egress proof (its output goes straight to the console)."""
    argv = [str(venv_python(repo_root)), "-I", str(SMOKE_SCRIPT), "--check-egress"]
    try:
        return subprocess.run(argv, check=False).returncode
    except OSError as exc:
        print(f"  PROBLEM: could not run {SMOKE_SCRIPT.name}: {exc}", flush=True)
        return 1


def check_tools(report: dict) -> list[str]:
    problems: list[str] = []
    if not report.get("bandit"):
        problems.append("bandit does not run from backend/.venv (run setup again)")
    caps = report.get("capabilities")
    if not isinstance(caps, dict):
        problems.append("data/capabilities.json is missing (setup did not finish its smoke scans)")
    else:
        bandit = caps.get("bandit") if isinstance(caps.get("bandit"), dict) else {}
        if not bandit.get("available"):
            problems.append("capabilities.json says Bandit is unavailable (run setup again)")
    return problems


def _block(label: str, value: object) -> str:
    if value is None:
        return f"  {label}: (missing)"
    text = json.dumps(value, indent=2)
    return f"  {label}:\n" + "\n".join("    " + line for line in text.splitlines())


def render(report: dict) -> str:
    lines = ["VibeScan doctor"]
    lines.append(f"  python   : {report['python'] or 'not found'}  ({report['python_path']})")
    lines.append(f"  uv       : {report['uv'] or 'not found'}")
    lines.append(f"  bandit   : {report['bandit'] or 'not available'}")
    lines.append(f"  semgrep  : {report['semgrep'] or 'not available'}")
    lines.append(f"  ollama   : {report['ollama'] or 'not reachable'}  ({report['ollama_url']})")
    lines.append(f"  data_dir : {report['data_dir']}")
    long_paths = report.get("long_paths")
    if long_paths is True:
        lines.append("  LongPathsEnabled: yes")
    elif long_paths is False:
        lines.append(
            "  LongPathsEnabled: NO (Windows paths over 260 characters may fail; "
            "run setup.cmd with -EnableLongPaths or keep the repo at C:\\Users\\<you>\\vibescan)"
        )
    lines.append(_block("capabilities.json", report["capabilities"]))
    lines.append(_block(".setup-done", report["setup_done"]))
    lines.append(_block("settings.seed.json", report["settings_seed"]))
    caps = report.get("capabilities")
    if isinstance(caps, dict) and not (caps.get("semgrep") or {}).get("available"):
        lines.append(
            "  WARNING: Semgrep is not available on this machine; "
            "Bandit and built-in checks are used (coverage reduced)."
        )
    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="VibeScan environment report (stdlib only).")
    parser.add_argument(
        "--check-tools", action="store_true", help="exit 1 when a required scanner is unavailable"
    )
    parser.add_argument(
        "--check-egress",
        action="store_true",
        help="run the smoke scan with a proxy sink and exit 1 when a scanner connects out",
    )
    parser.add_argument("--data-dir", type=Path, default=None)
    parser.add_argument("--url", default=DEFAULT_URL)
    args = parser.parse_args(argv)
    if args.check_egress:
        return check_egress()
    report = collect(args.data_dir or default_data_dir(), args.url.rstrip("/"))
    print(render(report), flush=True)
    if not args.check_tools:
        return 0
    problems = check_tools(report)
    for problem in problems:
        print(f"  PROBLEM: {problem}", flush=True)
    if problems:
        return 1
    print("  tools OK", flush=True)
    return 0


if __name__ == "__main__":
    sys.exit(main())
