"""Pin the CI workflow to the contract without a YAML parser (PyYAML is not a dependency)."""

from __future__ import annotations

import re
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[3]
CI_YML = REPO_ROOT / ".github" / "workflows" / "ci.yml"

REQUIRED_SNIPPETS = [
    "name: CI",
    "runs-on: ${{ matrix.os }}",
    "os: [ubuntu-24.04, windows-latest]",
    "uses: actions/checkout@v7",
    "uses: astral-sh/setup-uv@v10.3.0",
    "uses: actions/upload-artifact@v7",
    "run: uv sync --frozen --extra semgrep",
    "run: uv run ruff check .",
    "run: uv run ruff check ../scripts",
    "run: uv run pytest -q",
    "uses: subosito/flutter-action@v2",
    "flutter-version: 3.47.7",
    "run: flutter pub get",
    "run: flutter analyze",
    "run: flutter test",
    "run: python3 -I scripts/check_build_stamp.py",
    "dart format --output=none --set-exit-if-changed lib test",
    "flutter build web --release --csp --no-web-resources-cdn",
    "diff -r build/web ../backend/static/web -x .build-stamp -x .last_build_id",
    "name: web-build",
    "name: pubspec-lock",
    "bash -n setup.sh run.sh",
    "bash setup.sh --dry-run",
    "bash run.sh --dry-run",
    "shell: powershell",
    "powershell -NoProfile -ExecutionPolicy Bypass -File setup.ps1 -DryRun",
    "powershell -NoProfile -ExecutionPolicy Bypass -File run.ps1 -DryRun",
    "[System.Management.Automation.PSParser]::Tokenize",
    'VIBESCAN_NO_PAUSE: "1"',
    'cmd /d /c "setup.cmd -SkipModel"',
    "vs test",
    "127.0.0.1:11434",
    ".github\\ci\\run-check.ps1",
    "-ExpectExit 0",
    "-PreLockText",
    "now belongs to another program (python)",
    "VIBESCAN_TEST_FORBID_INSTALL",
    "the model qwen-ci:1b is not in the Ollama that is running",
    "scripts/windows/vibescan-common.ps1",
]


def text() -> str:
    data = CI_YML.read_bytes()
    assert b"\t" not in data, "YAML must not contain tabs"
    assert b"\r\n" not in data, "workflow files are LF"
    return data.decode("utf-8")


def test_ci_workflow_contains_contract_commands():
    body = text()
    missing = [s for s in REQUIRED_SNIPPETS if s not in body]
    assert missing == [], missing


def test_ci_workflow_declares_four_jobs():
    body = text()
    jobs = re.findall(r"^  ([a-z_-]+):\n    (?:name|runs-on|strategy)", body, re.M)
    assert jobs == ["backend", "frontend", "scripts", "setup-windows"], jobs


def test_setup_windows_job_runs_the_real_setup_and_run_on_windows_latest():
    body = text()
    job = body[body.index("  setup-windows:") :]
    assert "runs-on: windows-latest" in job
    assert "shell: pwsh" not in job
    for needle in (
        "'vs test\\vibescan'",  # a path containing a space
        "fake_ollama.py",
        "setup.cmd -SkipModel",
        "ollama_reused",
        "-Mode ctrl-c",
        "-Mode kill",
        "-ExpectInLog",
    ):
        assert needle in job, needle


def test_setup_windows_job_checks_the_interpreter_is_inside_the_kill_on_close_job():
    body = text()
    job = body[body.index("  setup-windows:") :]
    assert "-Mode kill -Grandchild" in job
    check = (REPO_ROOT / ".github" / "ci" / "run-check.ps1").read_text(encoding="ascii")
    for needle in (
        "OpenJobObjectW",
        "IsProcessInJob",
        "VibeScan-job-",
        "closing this window may leave scanner processes running",
        "vibescan-ci-grandchild",
    ):
        assert needle in check, needle


def test_setup_windows_helpers_are_ascii_crlf():
    for name in (
        "run-check.ps1",
        "send-ctrl-c.ps1",
        "check-start-in-job.ps1",
        "build-fake-ollama-exe.ps1",
    ):
        data = (REPO_ROOT / ".github" / "ci" / name).read_bytes()
        data.decode("ascii")
        assert not data.startswith(b"\xef\xbb\xbf")
        assert b"\n" not in data.replace(b"\r\n", b""), name


def test_ci_workflow_never_uses_pwsh_for_the_51_checks():
    body = text()
    assert "shell: pwsh" not in body, (
        "PowerShell steps must run under Windows PowerShell 5.1 (shell: powershell)"
    )


def test_ci_workflow_runs_backend_from_backend_dir():
    body = text()
    assert "working-directory: backend" in body
    assert "cache-dependency-glob: backend/uv.lock" in body


def test_setup_windows_job_starts_the_bundled_ollama_for_real():
    """CI used to reuse the fake Ollama every time, so the bundled-Ollama start path never ran."""
    body = text()
    job = body[body.index("  setup-windows:") :]
    for needle in (
        ".github\\ci\\check-start-in-job.ps1",
        ".github\\ci\\build-fake-ollama-exe.ps1",
        "-Mode ctrl-c -ExpectExit 0 -Ollama",
        "-Mode kill -Ollama",
        "Remove-StaleBitsJobs -DisplayName 'VibeScan Ollama'",
    ):
        assert needle in job, needle
    for needle in ("'.github/ci/check-start-in-job.ps1'", "'.github/ci/build-fake-ollama-exe.ps1'"):
        assert needle in body, needle  # in the tokenizer list
    # the stand-in is built after the step that stops the fake Ollama, never before
    assert job.index("Stop-Process -Id ([int]$env:FAKE_OLLAMA_PID) -Force\n") < job.index(
        "build-fake-ollama-exe.ps1"
    )
    check = (REPO_ROOT / ".github" / "ci" / "run-check.ps1").read_text(encoding="ascii")
    for needle in ("-Ollama", "OLLAMA_MODELS", "Ollama started (pid", "data\\logs\\ollama.log"):
        assert needle in check, needle
    unit = (REPO_ROOT / ".github" / "ci" / "check-start-in-job.ps1").read_text(encoding="ascii")
    for needle in (
        "VIBESCAN_PROBE",
        "-StdoutFile",
        "truncated",
        "VibeScan-job-",
        "Windows error 3",
    ):
        assert needle in unit, needle


def test_ci_workflow_pins_runner_images_and_action_majors():
    body = text()
    assert "ubuntu-latest" not in body
    assert body.count("os: [ubuntu-24.04, windows-latest]") == 2  # backend, scripts
    assert body.count("runs-on: ubuntu-24.04") == 1  # frontend
    assert body.count("uses: actions/checkout@v7") == 4  # one per job
    assert body.count("uses: actions/upload-artifact@v7") == 2
    assert body.count("uses: astral-sh/setup-uv@v10.3.0") == 1
    for old in ("actions/checkout@v4", "actions/upload-artifact@v4", "astral-sh/setup-uv@v6"):
        assert old not in body, old


GATE_IF = (
    "if: steps.flutter.outputs.present == 'true'"
    " && (github.event_name == 'pull_request' || github.ref == 'refs/heads/main')"
)


def _step(job: str, name: str) -> str:
    start = job.index(f"- name: {name}\n")
    end = job.find("\n      - ", start + 1)
    return job[start:] if end == -1 else job[start:end]


def _frontend_job(body: str) -> str:
    return body[body.index("  frontend:\n") : body.index("  scripts:\n")]


BRANCHES = (
    "branches: [main, feat/frontend, feat/m0-m1-foundation, feat/design-pass-**, "
    "feat/m3-**, feat/m5-**, feat/m6-**, plan/m3-m5-m6**]"
)
RULES_YML = REPO_ROOT / ".github" / "workflows" / "rules-mapping.yml"
USERNS = "sudo sysctl -w kernel.apparmor_restrict_unprivileged_userns=0"


def test_ci_workflow_pushes_of_the_design_pass_branches_run_ci():
    body = text()
    # one glob covers both lanes and their task branches (feat/design-pass-frontend/DF-03)
    assert BRANCHES in body
    # no literal lane names
    assert body.count("feat/design-pass-") == body.count("feat/design-pass-**")


def test_bundle_gates_run_only_on_pull_requests_and_main():
    job = _frontend_job(text())
    for name in ("Check the build stamp", "Committed bundle equals the build"):
        assert GATE_IF in _step(job, name), name
    for name in ("Resolve dependencies", "Test", "Build web", "Upload web build"):
        assert "github.event_name == 'pull_request'" not in _step(job, name), name


def test_feature_branch_pushes_still_upload_the_web_build():
    job = _frontend_job(text())
    upload = _step(job, "Upload web build")
    assert "if: ${{ !cancelled() && hashFiles('frontend/build/web/index.html') != '' }}" in upload
    assert "name: web-build" in upload
    assert job.index("- name: Build web") < job.index("- name: Upload web build")


def test_ci_workflow_pushes_of_the_lane_branches_run_ci():
    assert BRANCHES in text()


def test_backend_job_allows_user_namespaces_on_linux_before_pytest():
    body = text()
    backend = body[body.index("  backend:\n") : body.index("  frontend:\n")]
    step = backend[backend.rindex("- name:", 0, backend.index(USERNS)) : backend.index(USERNS)]
    assert "if: runner.os == 'Linux'" in step
    assert backend.index(USERNS) < backend.index("run: uv run pytest -q")


def test_rules_mapping_workflow_is_weekly_and_manual_only():
    body = RULES_YML.read_text(encoding="utf-8")
    for snippet in (
        "schedule:",
        "workflow_dispatch:",
        "runs-on: ubuntu-24.04",
        "uses: actions/checkout@v7",
        "uses: astral-sh/setup-uv@v10.3.0",
        "run: uv sync --frozen --extra semgrep",
        "run: uv run python ../scripts/fetch_rules.py\n",
        "run: uv run python ../scripts/fetch_rules.py --check --mapping",
    ):
        assert snippet in body, snippet
    assert "pull_request" not in body and "push:" not in body
    assert "schedule:" not in text()  # ci.yml itself never runs on a schedule


TASK_BRANCH_GUARD = "!(github.event_name == 'push' && contains(github.ref_name, '-lane-'))"


def test_no_stale_lane_globs():
    body = text()
    assert "feat/m2-**" not in body and "feat/m4-**" not in body


def test_dispatch_has_a_scope_input():
    body = text()
    for snippet in (
        "    inputs:\n      scope:",
        "type: choice",
        "options: [full, backend, frontend]",
        "default: full",
    ):
        assert snippet in body, snippet


def test_jobs_follow_the_dispatch_scope():
    body = text()
    backend = body[body.index("  backend:\n") : body.index("  frontend:\n")]
    assert "&& inputs.scope != 'frontend'" in backend
    assert "if: inputs.scope != 'backend'" in _frontend_job(body)
    for job in ("  scripts:\n", "  setup-windows:\n"):
        part = body[body.index(job) :]
        assert "(inputs.scope == '' || inputs.scope == 'full')" in part[: part.index("runs-on:")]


def test_task_branch_pushes_skip_the_web_build():
    job = _frontend_job(text())
    assert TASK_BRANCH_GUARD in _step(job, "Build web")
    assert TASK_BRANCH_GUARD not in _step(job, "Test")


def test_pushes_without_frontend_changes_skip_the_flutter_steps():
    job = _frontend_job(text())
    detect = _step(job, "detect the Flutter project")
    assert 'git diff --quiet "$BASE" "$GITHUB_SHA" -- frontend .github/workflows' in detect
    assert 'git merge-base origin/plan/m3-m5-m6 "$GITHUB_SHA"' in detect
    assert "refs/heads/main" in detect and "0000000000000000000000000000000000000000" in detect
    assert "fetch-depth: 0" in job[: job.index("- name: detect the Flutter project")]


def test_docs_only_changes_skip_the_workflow():
    """A push or pull request that changes only docs, Markdown or the licence creates no job."""
    body = CI_YML.read_text(encoding="utf-8")
    on_block = body[body.index("\non:") : body.index("\njobs:")]
    push_block = on_block[on_block.index("  push:") : on_block.index("  pull_request:")]
    pr_block = on_block[on_block.index("  pull_request:") : on_block.index("  workflow_dispatch:")]
    for block in (push_block, pr_block):
        assert "paths-ignore:" in block
        for pattern in ('"docs/**"', '"**/*.md"', '"LICENSE"'):
            assert pattern in block, pattern
    # Never ignore anything that changes what ships.
    for pattern in ("frontend", "backend", "scripts", ".github"):
        assert pattern not in push_block.split("paths-ignore:")[1]
