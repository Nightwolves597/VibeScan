# ruff: noqa: F811
import json
import shutil
import threading
from pathlib import Path
from types import SimpleNamespace

import pytest
from sqlalchemy import select

from app.config import Settings
from app.db.models import Finding
from app.findings.semgrep_map import OVERRIDES_FILE
from app.jobs import events as events_mod
from app.jobs import pipeline, progress_plan
from app.jobs.cancel import CancelToken
from app.jobs.pipeline import run_scan
from app.scanners import semgrep_runner
from tests.conftest import FIXTURE_PROJECTS
from tests.helpers import make_zip, zip_project
from tests.script_helpers import load_script
from tests.seed import seed_project
from tests.unit.test_run_scan import (  # noqa: F401
    CAPS_OK,
    _load,
    _seed,
    needs_bandit,
    no_analyzer_files,
    sf,
    tmp_data_dir,
)

TESTS = Path(__file__).resolve().parents[1]
SHELL = "python.lang.security.audit.subprocess-shell-true.subprocess-shell-true"
INNER = "javascript.browser.security.insecure-document-method.insecure-innerhtml"
VULN = b"import subprocess\nsubprocess.call(cmd, shell=True)\n"
JS = b"el.innerHTML = q;\n"
pytestmark = needs_bandit


@pytest.fixture
def semgrep_on(sf, settings, tmp_path, monkeypatch):
    rules = tmp_path / "rules"
    shutil.copytree(settings.rules_dir, rules, ignore=shutil.ignore_patterns("vendor"))
    fr = load_script("fetch_rules")
    fr.write_vendor(
        rules / "vendor",
        {"default": f"rules:\n  - id: {SHELL}\n", "nodejsscan": f"rules:\n  - id: {INNER}\n"},
        {"default": 1, "nodejsscan": 1},
        dict(fr.PACKS),
    )
    monkeypatch.setattr(Settings, "rules_dir", property(lambda self: rules))
    caps = {**CAPS_OK, "semgrep": {"available": True, "version": "1.181.0", "reason": None}}
    settings.capabilities_path.write_text(json.dumps(caps), encoding="utf-8")

    def use(scenario: str) -> None:
        monkeypatch.setattr(
            semgrep_runner,
            "SEMGREP_ENTRY",
            [
                "-I",
                str(TESTS / "fakes" / "fake_semgrep.py"),
                "--fake-scenario",
                str(TESTS / "fixtures" / "semgrep" / "scenarios" / f"{scenario}.json"),
            ],
        )

    return SimpleNamespace(rules=rules, use=use, caps=caps)


def scan(sf, settings, tmp_path, files, token=None, name="upload.zip", **seed):
    scan_id = _seed(sf, make_zip(tmp_path, files, name=name), **seed)
    run_scan(scan_id, sf, settings, token or CancelToken())
    return _load(sf, scan_id)


def summary_of(row):
    return json.loads(row.summary_json)


def test_both_tools_merge_and_rows_are_stored_per_phase(sf, settings, tmp_path, semgrep_on):
    semgrep_on.use("ok_small")  # shell=True at app.py:2 (CWE-78) and innerHTML at web/x.js:1
    row, _, events, findings, _ = scan(
        sf, settings, tmp_path, {".semgrepignore": b"*\n", "app.py": VULN, "web/x.js": JS}
    )
    by_tool = {
        f.source_tool: [x.id for x in findings if x.source_tool == f.source_tool] for f in findings
    }
    assert max(by_tool["analyzer"]) < min(by_tool["bandit"]) < min(by_tool["semgrep"])
    merged = [
        f for f in findings if json.loads(f.evidence_json).get("tools") == ["bandit", "semgrep"]
    ]
    assert len(merged) == 1 and merged[0].source_tool == "bandit"
    s = summary_of(row)
    assert (
        s["by_tool"]["semgrep"] == 1
        and s["corroborated"] == 1
        and s["scanner"]["semgrep"]["status"] == "ran"
    )
    assert not [f for f in findings if "Users." in f.rule_id or "rules.vendor" in f.rule_id]
    assert "Merged 1 duplicate finding(s) across scanners" in [e.message for e in events]
    assert set(s["scanner"]["semgrep"]) >= {
        "returncode",
        "duration_s",
        "timed_out",
        "killed_for_memory",
        "errors",
        "status",
        "skip_code",
        "version",
        "jobs",
        "max_memory_mib",
        "retried_single_job",
        "rules",
        "files_scanned",
        "results_raw",
        "results_kept",
        "dropped",
        "warnings",
        "warning_counts",
        "files_timed_out",
    }


def test_progress_passes_four_values_during_semgrep(
    sf, settings, tmp_path, semgrep_on, monkeypatch
):
    semgrep_on.use("slow_ok")  # sleeps 2.5 s, then writes ok_small's results
    monkeypatch.setattr(progress_plan, "SEMGREP_BASE_S", 1.0)
    monkeypatch.setattr(events_mod, "PROGRESS_MIN_INTERVAL_S", 0.05)
    seen: list[int] = []
    real = events_mod.ScanEvents.progress

    def spy(self, pct, **kw):
        real(self, pct, **kw)
        if self.phase == "semgrep":
            seen.append(self.pct)

    monkeypatch.setattr(events_mod.ScanEvents, "progress", spy)
    scan(sf, settings, tmp_path, {"app.py": VULN, "web/x.js": JS})
    assert len(set(seen)) >= 4 and seen == sorted(seen)


def test_cancel_mid_semgrep_ends_cancelled_with_no_findings(
    sf, settings, tmp_path, semgrep_on, monkeypatch
):
    semgrep_on.use("sleep")
    token = CancelToken()
    real = pipeline.run_semgrep

    def run_then_cancel(*a, **kw):
        threading.Timer(1.0, token.set).start()
        return real(*a, **kw)

    monkeypatch.setattr(pipeline, "run_semgrep", run_then_cancel)
    row, _, events, findings, _ = scan(sf, settings, tmp_path, {"app.py": VULN}, token=token)
    assert (row.status, row.phase, findings, events[-1].message) == (
        "cancelled",
        "semgrep",
        [],
        "Cancelled by user",
    )
    assert not [e for e in events if "retrying with one job" in e.message]


def test_semgrep_crash_keeps_bandit_findings_and_skips_with_no_output(
    sf, settings, tmp_path, semgrep_on, no_analyzer_files
):
    semgrep_on.use("crash_no_json")
    row, _, _, findings, _ = scan(sf, settings, tmp_path, {"app.py": VULN})
    s = summary_of(row)
    assert row.status == "done" and {f.source_tool for f in findings} == {"bandit"}
    assert (s["scanner"]["semgrep"]["status"], s["scanner"]["semgrep"]["skip_code"]) == (
        "skipped",
        "no_output",
    )
    assert any(e.startswith("semgrep: produced no output (exit 2)") for e in s["scanner_errors"])
    assert (s["coverage"]["injection"], s["coverage_reasons"]["api_auth"]) == (
        "partial",
        "no_output",
    )


def test_a_malformed_overrides_file_keeps_both_tools_and_warns(
    sf, settings, tmp_path, semgrep_on
):  # review M2
    (semgrep_on.rules / OVERRIDES_FILE).write_text("overrides: [unclosed\n", encoding="utf-8")
    semgrep_on.use("ok_small")
    row, _, _, findings, _ = scan(sf, settings, tmp_path, {"app.py": VULN, "web/x.js": JS})
    s = summary_of(row)
    assert row.status == "done" and {"bandit", "semgrep"} <= {f.source_tool for f in findings}
    assert s["scanner"]["semgrep"]["status"] == "ran"
    assert s["scanner"]["semgrep"]["warnings"][0] == pipeline.OVERRIDES_UNREADABLE_WARNING


def test_semgrep_unavailable_mixed_upload_keeps_the_python_grade_and_names_languages(
    sf, settings, tmp_path, semgrep_on
):  # RF 1
    caps = {
        **semgrep_on.caps,
        "semgrep": {
            "available": False,
            "version": None,
            "reason": "the semgrep extra did not resolve on this platform",
        },
    }
    settings.capabilities_path.write_text(json.dumps(caps), encoding="utf-8")
    row, _, events, _, _ = scan(
        sf,
        settings,
        tmp_path,
        {"app.py": VULN, "web/app.js": JS, "api/index.php": b"<?php echo 1;\n"},
    )
    s = summary_of(row)
    assert row.status == "done" and s["grade"] is not None and s["coverage"]["injection"] == "ran"
    assert {k: s["languages"][k]["reason"] for k in ("javascript", "php")} == {
        "javascript": "semgrep_unavailable",
        "php": "semgrep_unavailable",
    }
    assert (
        "Semgrep isn't available on this PC (the semgrep extra did not resolve on this platform). JavaScript and "
        "PHP files were not scanned; Python is still checked by Bandit."
    ) in [e.message for e in events if e.level == "warn"]


def test_vendor_rules_deleted_after_setup_skip_semgrep_with_rules_missing(
    sf, settings, tmp_path, semgrep_on, no_analyzer_files
):  # RF 5
    shutil.rmtree(semgrep_on.rules / "vendor")
    row, _, events, _, _ = scan(sf, settings, tmp_path, {"app.py": VULN, "web/x.js": JS})
    s = summary_of(row)
    assert row.status == "done" and s["scanner"]["semgrep"]["skip_code"] == "rules_missing"
    assert (
        s["coverage_reasons"]["api_auth"] == "rules_missing"
        and s["languages"]["javascript"]["reason"] == "rules_missing"
    )
    assert pipeline.RULES_MISSING_MESSAGE in [e.message for e in events]
    assert pipeline.RULES_MISSING_ERROR in s["scanner"]["semgrep"]["errors"]


def _old_rows(sf, scan_id):
    """Scanner rows of `scan_id` keyed by (file, line)."""
    with sf() as s:
        rows = s.scalars(select(Finding).where(Finding.scan_id == scan_id)).all()
        return {(f.file, f.line_start): f for f in rows if f.source_tool != "analyzer"}


def test_a_rescan_with_rules_missing_resolves_only_what_bandit_rechecked(
    sf, settings, tmp_path, semgrep_on
):  # R44
    pid = seed_project(sf, "p")
    semgrep_on.use("ok_small")  # shell=True in app.py (Bandit + Semgrep), innerHTML in web/x.js
    files = {"app.py": VULN, "web/x.js": JS}
    first, *_ = scan(sf, settings, tmp_path, files, name="1.zip", project_id=pid)
    shutil.rmtree(semgrep_on.rules / "vendor")
    clean = {"app.py": b"print(1)\n", "web/x.js": JS}
    second, *_ = scan(sf, settings, tmp_path, clean, name="2.zip", project_id=pid)
    s = summary_of(second)
    assert s["scanner"]["semgrep"]["skip_code"] == "rules_missing"
    # Bandit covers xss_csrf_ssrf, so the category rule alone would resolve the innerHTML row.
    assert s["coverage"]["xss_csrf_ssrf"] == "ran"
    old = _old_rows(sf, first.id)
    shell, inner = old[("app.py", 2)], old[("web/x.js", 1)]
    assert json.loads(shell.evidence_json)["tools"] == ["bandit", "semgrep"]
    assert shell.resolved_at is not None  # Bandit ran on app.py and no longer reports it
    assert inner.source_tool == "semgrep" and inner.resolved_at is None  # nothing re-checked it


def test_a_file_skipped_by_inventory_on_the_rescan_is_not_resolved(sf, settings, tmp_path):  # R44
    pid = seed_project(sf, "p")
    files = {"app.py": VULN, "b.py": b"x = 1\n"}
    first, *_ = scan(sf, settings, tmp_path, files, name="1.zip", project_id=pid)
    binary = {"app.py": b"\x00" + VULN, "b.py": b"x = 1\n"}  # inventory skips app.py as binary
    second, *_ = scan(sf, settings, tmp_path, binary, name="2.zip", project_id=pid)
    assert summary_of(second)["coverage"]["injection"] == "ran"
    old = _old_rows(sf, first.id)
    assert old and {f for f, _ in old} == {"app.py"}
    assert all(r.resolved_at is None for r in old.values())
    assert summary_of(second)["carry"]["resolved"] == 0


def test_a_python_file_bandit_cannot_parse_on_the_rescan_keeps_its_findings(
    sf, settings, tmp_path
):  # R44: a syntax error is not a fix
    pid = seed_project(sf, "p")
    first, *_ = scan(sf, settings, tmp_path, {"app.py": VULN}, name="1.zip", project_id=pid)
    broken = {"app.py": b"import subprocess\nsubprocess.call(cmd, shell=True\n"}
    second, *_ = scan(sf, settings, tmp_path, broken, name="2.zip", project_id=pid)
    s = summary_of(second)
    assert s["scanner"]["bandit"]["status"] == "ran"
    assert any("app.py" in e for e in s["scanner"]["bandit"]["errors"])
    assert s["files_scanned"] == 1  # still counted as scanned for the summary
    old = _old_rows(sf, first.id)
    assert old and all(r.resolved_at is None for r in old.values())
    assert s["carry"]["resolved"] == 0


@pytest.mark.parametrize("scenario", ["rescan_unparsed_js", "rescan_timeout_js"])
def test_a_file_semgrep_could_not_fully_check_on_the_rescan_keeps_its_findings(
    sf, settings, tmp_path, semgrep_on, scenario
):  # R44: PartialParsing and per-file Timeout/OutOfMemory files were not re-checked
    pid = seed_project(sf, "p")
    semgrep_on.use("ok_small")  # shell=True in app.py (Bandit + Semgrep), innerHTML in web/x.js
    files = {"app.py": VULN, "web/x.js": JS}
    first, *_ = scan(sf, settings, tmp_path, files, name="1.zip", project_id=pid)
    semgrep_on.use(scenario)  # no results; web/x.js only partly checked
    clean = {"app.py": b"print(1)\n", "web/x.js": JS}
    second, *_ = scan(sf, settings, tmp_path, clean, name="2.zip", project_id=pid)
    s = summary_of(second)
    assert s["scanner"]["semgrep"]["status"] == "ran"
    assert s["files_scanned"] == 2  # x.js still counts as scanned for the summary
    old = _old_rows(sf, first.id)
    shell, inner = old[("app.py", 2)], old[("web/x.js", 1)]
    assert shell.resolved_at is not None  # app.py was fully re-checked and is clean now
    assert inner.resolved_at is None  # x.js was not, so its finding stays open


def test_two_thousand_findings_cap_events_and_keep_the_phase_log(
    sf, settings, tmp_path, semgrep_on
):  # RF 3
    semgrep_on.use("many")  # 2,000 innerHTML results across f0.js..f49.js
    files = {
        f"f{n}.js": "".join(f"el.innerHTML = q{i};\n" for i in range(41)).encode()
        for n in range(50)
    }
    row, _, events, findings, _ = scan(sf, settings, tmp_path, files)
    announced = [e for e in events if e.type == "finding"]
    more = [
        e
        for e in events
        if e.type is None and e.message.endswith("more findings (shown on the results page)")
    ]
    assert len([f for f in findings if f.source_tool == "semgrep"]) == 2000
    assert len(announced) == 12 and [e.message for e in more] == [
        "…and 1,988 more findings (shown on the results page)"
    ]
    assert "Running Semgrep (2 rules, " in " ".join(e.message for e in events)


def test_targeted_scans(sf, settings, tmp_path, semgrep_on):
    semgrep_on.use("targeted_mix")  # one injection, one xss and one exposure result
    row, _, _, findings, _ = scan(
        sf,
        settings,
        tmp_path,
        {"app.py": VULN, "web/x.js": JS},
        mode="targeted",
        categories=["injection"],
    )
    assert {f.category for f in findings if f.source_tool == "semgrep"} <= {"injection"}
    assert summary_of(row)["scanner"]["semgrep"]["dropped"]["targeted"] == 2
    row, *_ = scan(
        sf,
        settings,
        tmp_path,
        {"app.py": VULN},
        name="b.zip",
        mode="targeted",
        categories=["rate_limit"],
    )
    assert summary_of(row)["scanner"]["semgrep"]["skip_code"] == "no_detector"


def test_a_timeout_with_json_is_partial_and_keeps_results(
    sf, settings, tmp_path, semgrep_on, monkeypatch
):
    semgrep_on.use("sleep")  # writes one result first, then sleeps 60 s
    monkeypatch.setattr(settings, "scanner_timeout_s", 2)
    row, _, events, _, _ = scan(sf, settings, tmp_path, {"app.py": VULN})
    diag = summary_of(row)["scanner"]["semgrep"]
    assert (diag["status"], diag["timed_out"], diag["results_kept"]) == (
        "partial",
        True,
        1,
    )  # merged into Bandit's row
    assert "Semgrep timed out after 2 s; results so far were kept" in [e.message for e in events]


def test_partial_parsing_is_a_warning_not_an_error(sf, settings, tmp_path, semgrep_on):
    semgrep_on.use("partial_parsing")  # exit 0, two PartialParsing warn entries
    row, _, events, _, _ = scan(sf, settings, tmp_path, {"app.py": VULN})
    diag = summary_of(row)["scanner"]["semgrep"]
    assert (diag["status"], diag["warning_counts"], diag["errors"]) == (
        "ran",
        {"PartialParsing": 2},
        [],
    )
    assert "Semgrep could not parse 2 file(s)" in [e.message for e in events]


VENDOR = Path(__file__).resolve().parents[2] / "rules" / "vendor"


@pytest.mark.semgrep
@pytest.mark.skipif(
    not (VENDOR / "manifest.json").is_file(), reason="needs the vendored packs (dev machine)"
)
def test_clean_control_has_no_critical_or_high_with_the_vendored_packs(
    sf, settings, tmp_path
):  # acceptance 7
    settings.capabilities_path.write_text(
        json.dumps(
            {**CAPS_OK, "semgrep": {"available": True, "version": "1.181.0", "reason": None}}
        ),
        encoding="utf-8",
    )
    scan_id = _seed(sf, zip_project(tmp_path, FIXTURE_PROJECTS / "clean-control"))
    run_scan(scan_id, sf, settings, CancelToken())
    row, _, _, findings, _ = _load(sf, scan_id)
    assert summary_of(row)["scanner"]["semgrep"]["status"] == "ran"
    assert not [f for f in findings if f.severity in ("critical", "high")]
