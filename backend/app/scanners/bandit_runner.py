"""Run Bandit as `<venv python> -I -m bandit` inside run_hardened. Never imports uploaded code."""

from collections.abc import Callable
from pathlib import Path

from app.config import Settings
from app.findings.categories import BANDIT_TEST_TO_CATEGORY, Category
from app.intake.workspace import Workspace
from app.jobs.cancel import CancelToken
from app.jobs.procs import ProcResult, default_memory_cap, run_hardened, scanner_env, venv_python

_HARDCODED_PASSWORD_TESTS = ("B105", "B106", "B107")

BANDIT_CATEGORY_TESTS: dict[str, list[str]] = {str(c): [] for c in Category}
for _test_id, _cat in BANDIT_TEST_TO_CATEGORY.items():
    BANDIT_CATEGORY_TESTS[str(_cat)].append(_test_id)
BANDIT_CATEGORY_TESTS[str(Category.jwt)].extend(_HARDCODED_PASSWORD_TESTS)
for _ids in BANDIT_CATEGORY_TESTS.values():
    _ids.sort()

# Bandit treats every `-x` entry as an fnmatch glob over the full file path (and, when the entry is
# an existing directory, as `dir/*`). Entries REPLACE Bandit's built-in exclude list. Plain names
# such as `.git` would also be substring-matched, which dropped `.github/` and `my.github.io/`.
BANDIT_EXCLUDES = "*/.git/*,*/node_modules/*,*/__pycache__/*"

SKIPPED = ProcResult(returncode=0, stdout=b"", stderr=b"", duration_s=0.0)


def bandit_argv(ws: Workspace, settings: Settings, test_ids: list[str] | None) -> list[str]:
    argv = [
        venv_python(),
        "-I",
        "-m",
        "bandit",
        "-r",
        str(ws.src),
        "-f",
        "json",
        "-o",
        str(ws.scratch / "bandit.json"),
        "--exit-zero",
        "-q",
        "--ignore-nosec",
        "-c",
        str(settings.rules_dir / "bandit.yaml"),
        "-x",
        BANDIT_EXCLUDES,
    ]
    if test_ids:
        argv += ["-t", ",".join(test_ids)]
    return argv


def run_bandit(
    ws: Workspace,
    settings: Settings,
    cancel: CancelToken,
    test_ids: list[str] | None = None,
    *,
    on_tick: Callable[[float], None] | None = None,
) -> tuple[ProcResult, Path]:
    out = ws.scratch / "bandit.json"
    if test_ids is not None and len(test_ids) == 0:
        return SKIPPED, out
    result = run_hardened(
        bandit_argv(ws, settings, test_ids),
        cwd=ws.scratch,
        timeout_s=settings.scanner_timeout_s,
        env=scanner_env(ws.scratch, proxy=settings.child_proxy_for_tests),
        memory_cap_bytes=default_memory_cap(),
        cancel=cancel,
        on_tick=on_tick,
    )
    return result, out
