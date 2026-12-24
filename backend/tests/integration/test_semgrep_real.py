import importlib.util
import shutil
from pathlib import Path

import pytest

from app.findings.normalize import relative_file
from app.intake.workspace import create_workspace
from app.jobs.cancel import CancelToken
from app.scanners import semgrep_runner as sr
from app.scanners.semgrep_rules import load_ruleset, strip_config_prefix

pytestmark = [
    pytest.mark.semgrep,
    pytest.mark.skipif(
        importlib.util.find_spec("semgrep") is None, reason="semgrep extra not installed"
    ),
]

TESTS = Path(__file__).resolve().parents[1]
FIXTURE_RULES = TESTS / "fixtures" / "semgrep" / "rules"


def test_real_semgrep_scans_tests_and_vendor_honours_our_ignore_and_reports_nosemgrep(
    tmp_path, settings
):
    ws = create_workspace(tmp_path / "ws")
    files = {
        "app.py": "eval(a)  # nosemgrep\n",
        "tests/t.py": "eval(b)\n",
        "vendor/v.py": "eval(c)\n",
        "build/b.py": "eval(d)\n",
        "weird [x].py": "eval(e)\n",
        "web/x.js": "el.innerHTML = q;\n",
    }
    for rel, text in files.items():
        (ws.src / rel).parent.mkdir(parents=True, exist_ok=True)
        (ws.src / rel).write_text(text, encoding="utf-8")
    rules = tmp_path / "rules"
    shutil.copytree(FIXTURE_RULES, rules / "custom")
    rs = load_ruleset(rules)
    sr.write_semgrepignore(ws, ["weird [x].py"])
    out = sr.run_semgrep(ws, settings, CancelToken(), rs)
    data = sr.load_output(out.output).output
    assert data is not None, (
        out.result.returncode,
        out.jobs,
        out.retried_single_job,
        out.result.killed_for_memory,
        out.result.stderr.decode("utf-8", "replace")[-2000:],
    )
    scanned = {relative_file(p, ws.src) for p in data.scanned}
    assert {"app.py", "tests/t.py", "vendor/v.py", "build/b.py", "web/x.js"} <= scanned
    assert "weird [x].py" not in scanned
    hits = {
        (
            relative_file(r.path, ws.src),
            strip_config_prefix(r.check_id, rs.known_ids, rs.config_dirs)[0],
        )
        for r in data.results
    }
    assert ("app.py", "vibescan-test-eval") in hits and (
        "web/x.js",
        "vibescan-test-innerhtml",
    ) in hits
    assert all("Users." not in rid and "rules." not in rid for _, rid in hits)
