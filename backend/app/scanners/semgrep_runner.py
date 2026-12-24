"""Run Semgrep as `<venv python> -I -c <entrypoint>` inside run_hardened. Never imports uploads.

The argv is a pure function of the rule set and the workspace; our own `.semgrepignore` replaces
Semgrep's built-in ignore list (which would skip tests/, vendor/, build/). On Windows a failed
parallel run is retried once with one job (access violations in worker processes were seen there).
"""

from __future__ import annotations

import ctypes
import os
import sys
import tempfile
from collections.abc import Callable, Sequence
from dataclasses import dataclass
from pathlib import Path

import psutil

from app.config import Settings
from app.intake.workspace import Workspace
from app.jobs.cancel import CancelToken
from app.jobs.procs import ProcResult, default_memory_cap, run_hardened, scanner_env, venv_python
from app.scanners.parsers import SemgrepOutput, parse_semgrep_json
from app.scanners.semgrep_rules import RuleSet

# `python -m semgrep` is deprecated and exits 2 on 1.181 (REVIEW-NOTES B-08).
SEMGREP_ENTRY: list[str] = [
    "-I",
    "-c",
    "from semgrep.console_scripts.entrypoint import main; main()",
]
OFFLINE_FLAGS = (
    "--metrics=off",
    "--disable-version-check",
    "--oss-only",
    "--no-secrets-validation",
)
OUTPUT_NAME = "semgrep.json"
IGNORE_MAX_PATHS = 2000
MAX_SEMGREP_JSON_BYTES = 64 * 1024 * 1024
MAX_CAPTURE_BYTES = 1024 * 1024
_SHIPPED_RETRY_PLATFORMS = frozenset({"win32"})
_retry_platforms: frozenset[str] = _SHIPPED_RETRY_PLATFORMS  # tests patch this one

_IGNORE_HEADER = (
    "# VibeScan: replaces Semgrep's built-in ignore list, which skips tests/, vendor/, build/ ...",
    "# Intake already removed node_modules/, .git/, dist/, build output, *.min.js, *.map, *.d.ts.",
)
_IGNORE_ESCAPES = {ord(c): "\\" + c for c in "\\#!*?[]"}


@dataclass
class SemgrepRun:
    result: ProcResult  # the final attempt
    output: Path  # <ws.scratch>/semgrep.json
    jobs: int  # -j of the final attempt
    max_memory_mib: int
    retried_single_job: bool


@dataclass(frozen=True)
class LoadedOutput:
    output: SemgrepOutput | None
    problem: str | None  # None | "missing" | "oversize" | "invalid"
    size: int


def semgrep_jobs(settings: Settings) -> int:
    """`-j`: the setting when 1..8, else max(2, min(4, physical cores // 2, RAM GiB // 4))."""
    if 1 <= settings.semgrep_jobs <= 8:
        return settings.semgrep_jobs
    physical = psutil.cpu_count(logical=False) or (os.cpu_count() or 2) // 2
    ram_gib = psutil.virtual_memory().total // 1024**3
    return max(2, min(4, physical // 2, ram_gib // 4))


def semgrep_max_memory_mib(settings: Settings) -> int:
    if settings.semgrep_max_memory_mib > 0:
        return settings.semgrep_max_memory_mib
    return max(512, int(default_memory_cap() / 2**20 * 0.75))


def escape_ignore_path(rel: str) -> str:
    """Gitignore-style escaping: a backslash before `\\ # ! * ? [ ]` and every trailing space."""
    body = rel.rstrip(" ")
    trailing = len(rel) - len(body)
    return body.translate(_IGNORE_ESCAPES) + "\\ " * trailing


def write_semgrepignore(ws: Workspace, skipped: Sequence[str]) -> Path:
    """Write `<ws.root>/.semgrepignore` (UTF-8, LF): inventory-skipped files, at most 2,000."""
    lines = [*_IGNORE_HEADER, "*.vibescan-quarantined"]
    lines += ["/src/" + escape_ignore_path(rel) for rel in list(skipped)[:IGNORE_MAX_PATHS]]
    path = ws.root / ".semgrepignore"
    with path.open("w", encoding="utf-8", newline="\n") as handle:
        handle.write("\n".join(lines) + "\n")
    return path


def semgrep_argv(ruleset: RuleSet, ws: Workspace, jobs: int, max_memory_mib: int) -> list[str]:
    argv = [venv_python(), *SEMGREP_ENTRY, "scan"]
    for config in ruleset.configs:
        argv += ["--config", str(config)]
    argv += [
        *OFFLINE_FLAGS,
        "--no-git-ignore",
        "--disable-nosem",
        "--project-root",
        str(ws.root),
        "--json",
        "--output",
        str(ws.scratch / OUTPUT_NAME),
        "--quiet",
        "-j",
        str(jobs),
        "--max-memory",
        str(max_memory_mib),
        "--timeout",
        "5",
        "--timeout-threshold",
        "3",
        "--max-target-bytes",
        "1048576",
        str(ws.src),
    ]
    return argv


def load_output(path: Path) -> LoadedOutput:
    try:
        size = path.stat().st_size
    except OSError:
        return LoadedOutput(None, "missing", 0)
    if size > MAX_SEMGREP_JSON_BYTES:
        return LoadedOutput(None, "oversize", size)
    try:
        data = path.read_bytes()
    except OSError:
        return LoadedOutput(None, "missing", size)
    try:
        return LoadedOutput(parse_semgrep_json(data), None, size)
    except ValueError:
        return LoadedOutput(None, "invalid", size)


def needs_single_job_retry(result: ProcResult, output: Path, jobs: int) -> bool:
    """Retry only on the retry platforms, after a failed parallel run that was not cut short."""
    if sys.platform not in _retry_platforms or jobs <= 1:
        return False
    if result.cancelled or result.timed_out:
        return False
    if result.killed_for_memory:
        return True
    if result.returncode in (0, 1):
        return False
    parsed = load_output(output).output
    if parsed is None:
        return True
    return not parsed.results and any(e.level == "error" for e in parsed.errors)


def _short_temp_dir() -> str:
    """The system temp dir, in its 8.3 short form when the volume keeps one (Windows)."""
    path = tempfile.gettempdir()
    try:
        buf = ctypes.create_unicode_buffer(1024)
        n = ctypes.windll.kernel32.GetShortPathNameW(path, buf, len(buf))  # type: ignore[attr-defined]
    except (AttributeError, OSError):
        return path
    return buf.value if 0 < n < len(buf) else path


def semgrep_env(ws: Workspace, settings: Settings) -> dict[str, str]:
    """`scanner_env`, except TMP on Windows: semgrep-core fails rule validation ("The data area
    passed to a system call is too small") when TMP is a long path such as the scan's scratch
    dir (83+ characters failed on CI, 43 worked), so it keeps the system temp dir there."""
    env = scanner_env(ws.scratch, proxy=settings.child_proxy_for_tests)
    if sys.platform == "win32":
        env["TMP"] = _short_temp_dir()
    return env


def _attempt(
    ruleset: RuleSet,
    ws: Workspace,
    settings: Settings,
    cancel: CancelToken,
    jobs: int,
    max_memory_mib: int,
    timeout_s: int,
    on_tick: Callable[[float], None] | None,
) -> ProcResult:
    return run_hardened(
        semgrep_argv(ruleset, ws, jobs, max_memory_mib),
        cwd=ws.scratch,
        timeout_s=timeout_s,
        env=semgrep_env(ws, settings),
        memory_cap_bytes=default_memory_cap(),
        cancel=cancel,
        max_output_bytes=MAX_CAPTURE_BYTES,
        on_tick=on_tick,
    )


def run_semgrep(
    ws: Workspace,
    settings: Settings,
    cancel: CancelToken,
    ruleset: RuleSet,
    *,
    on_tick: Callable[[float], None] | None = None,
    on_retry: Callable[[], None] | None = None,
) -> SemgrepRun:
    output = ws.scratch / OUTPUT_NAME
    jobs = semgrep_jobs(settings)
    memory = semgrep_max_memory_mib(settings)
    first = _attempt(
        ruleset, ws, settings, cancel, jobs, memory, settings.scanner_timeout_s, on_tick
    )
    if not needs_single_job_retry(first, output, jobs):
        return SemgrepRun(first, output, jobs, memory, False)
    output.unlink(missing_ok=True)
    if on_retry is not None:
        on_retry()
    timeout_s = max(60, settings.scanner_timeout_s - int(first.duration_s))
    second = _attempt(ruleset, ws, settings, cancel, 1, memory, timeout_s, on_tick)
    return SemgrepRun(second, output, 1, memory, True)
