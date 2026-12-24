"""The setup capability smoke scans target exactly these two files; pin their content."""

from __future__ import annotations

import importlib.util
import json
import os
import subprocess
import sys
from pathlib import Path

import pytest
import yaml

REPO_ROOT = Path(__file__).resolve().parents[3]
RULE = REPO_ROOT / "backend" / "rules" / "custom" / "smoke.yaml"
RULE_FIXTURE = REPO_ROOT / "backend" / "rules" / "custom" / "smoke.py"
SMOKE_DIR = REPO_ROOT / "backend" / "tests" / "fixtures" / "smoke"
VULN = SMOKE_DIR / "vuln.py"

# `python -I -m semgrep` is deprecated in Semgrep 1.181 (exits 2); use the entrypoint instead.
SEMGREP_ENTRY = "from semgrep.console_scripts.entrypoint import main; main()"


def test_smoke_rule_yaml_shape():
    doc = yaml.safe_load(RULE.read_text(encoding="utf-8"))
    assert list(doc) == ["rules"]
    assert len(doc["rules"]) == 1
    rule = doc["rules"][0]
    assert rule["id"] == "vibescan-smoke-eval"
    assert rule["languages"] == ["python"]
    assert rule["severity"] == "WARNING"
    assert rule["pattern"] == "eval(...)"
    assert rule["metadata"]["vibescan"]["category"] == "injection"
    assert rule["metadata"]["license"] == "MIT"


def test_smoke_rule_has_ruleid_fixture_for_semgrep_test():
    text = RULE_FIXTURE.read_text(encoding="utf-8")
    assert "# ruleid: vibescan-smoke-eval" in text
    assert "# ok: vibescan-smoke-eval" in text


def test_smoke_fixture_contains_both_triggers():
    text = VULN.read_text(encoding="utf-8")
    assert "eval(input(" in text, "Semgrep smoke rule and Bandit B307 need an eval(input(...)) call"
    assert 'DB_PASSWORD = "' in text, "Bandit B105 needs a hardcoded password string"
    assert (SMOKE_DIR / "__init__.py").exists() is False, (
        "fixture dir must not be importable as a package"
    )


def _scanner_env() -> dict[str, str]:
    env = {k: v for k, v in os.environ.items() if not k.upper().endswith("_PROXY")}
    env["SEMGREP_SEND_METRICS"] = "off"
    env["SEMGREP_ENABLE_VERSION_CHECK"] = "0"
    env["PYTHONIOENCODING"] = "utf-8"
    return env


def test_bandit_hits_smoke_fixture(tmp_path):
    out = tmp_path / "bandit.json"
    argv = [
        sys.executable,
        "-I",
        "-m",
        "bandit",
        "-r",
        str(SMOKE_DIR),
        "-f",
        "json",
        "-o",
        str(out),
        "--exit-zero",
        "-q",
    ]
    proc = subprocess.run(
        argv,
        capture_output=True,
        text=True,
        timeout=300,
        cwd=str(tmp_path),
        env=_scanner_env(),
    )
    assert proc.returncode == 0, proc.stderr
    doc = json.loads(out.read_text(encoding="utf-8"))
    test_ids = {issue["test_id"] for issue in doc["results"]}
    assert {"B307", "B105"} <= test_ids, test_ids


@pytest.mark.skipif(
    importlib.util.find_spec("semgrep") is None,
    reason="semgrep extra not installed on this platform",
)
def test_semgrep_hits_smoke_fixture(tmp_path):
    argv = [
        sys.executable,
        "-I",
        "-c",
        SEMGREP_ENTRY,
        "scan",
        "--config",
        str(RULE),
        "--metrics=off",
        "--disable-version-check",
        "--json",
        "--quiet",
        "--no-git-ignore",
        # Name the file, not the directory: Semgrep's default ignore list skips any `tests/`
        # directory it walks, but always scans a file that is named explicitly.
        str(VULN),
    ]
    proc = subprocess.run(
        argv,
        capture_output=True,
        text=True,
        timeout=600,
        cwd=str(tmp_path),
        env=_scanner_env(),
    )
    assert proc.returncode == 0, proc.stderr
    doc = json.loads(proc.stdout)
    check_ids = [r["check_id"] for r in doc["results"]]
    assert len(check_ids) == 1, check_ids
    assert check_ids[0].endswith("vibescan-smoke-eval")
    assert doc["results"][0]["path"].replace("\\", "/").endswith("smoke/vuln.py")
