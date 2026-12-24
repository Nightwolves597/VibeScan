from types import SimpleNamespace as F

import pytest

from app.findings.coverage import (
    COVERAGE_REASON_CODES,
    EMAIL_REASON_CODES,
    NETWORK_REASON_CODES,
    PARTIAL_REASON_CODES,
    compute_coverage,
    compute_languages,
    covers,
)
from app.findings.coverage import (
    ScannerOutcome as O,
)

RAN = O("ran", None, True, True)
NO_SEMGREP = O("skipped", "semgrep_unavailable", True, False)


@pytest.mark.parametrize(
    "selected,outcomes,cat,expected",
    [
        (None, {"bandit": RAN, "semgrep": NO_SEMGREP}, "injection", ("ran", None)),  # ARM64 Python
        (
            None,
            {"bandit": RAN, "semgrep": NO_SEMGREP},
            "api_auth",
            ("skipped", "semgrep_unavailable"),
        ),
        (
            None,
            {"bandit": O("skipped", "no_python_files", False, True), "semgrep": NO_SEMGREP},
            "injection",
            ("skipped", "semgrep_unavailable"),
        ),  # JS-only, no Semgrep
        (
            None,
            {"bandit": RAN, "semgrep": O("skipped", "rules_missing", True, False)},
            "api_auth",
            ("skipped", "rules_missing"),
        ),
        (["injection"], {"bandit": RAN, "semgrep": RAN}, "exposure", ("n/a", "targeted_excluded")),
        (None, {"bandit": RAN, "semgrep": RAN}, "email_auth", ("n/a", "not_applicable")),
        (None, {"bandit": RAN, "semgrep": RAN}, "rate_limit", ("skipped", "no_detector")),
        (
            None,
            {"bandit": RAN, "semgrep": O("partial", None, True, True)},
            "injection",
            ("partial", None),
        ),
        (
            None,
            {"bandit": O("skipped", "scanner_unavailable", True, False), "semgrep": RAN},
            "injection",
            ("ran", None),
        ),
        (
            None,
            {
                "bandit": O("skipped", "all_files_skipped", False, True),
                "semgrep": O("skipped", "semgrep_unavailable", False, False),
            },
            "injection",
            ("skipped", "all_files_skipped"),
        ),
        (
            None,
            {
                "bandit": O("skipped", "no_python_files", False, True),
                "semgrep": O("skipped", "no_supported_files", False, True),
            },
            "injection",
            ("skipped", "no_supported_files"),
        ),
        (
            None,
            {
                "bandit": O("skipped", "no_output", True, True),
                "semgrep": O("skipped", "no_output", True, True),
            },
            "injection",
            ("skipped", "no_output"),
        ),
        (None, {"bandit": RAN}, "api_auth", ("skipped", "no_detector")),  # Bandit-only (M2-B14)
    ],
)
def test_coverage_matrix(selected, outcomes, cat, expected):
    coverage, reasons = compute_coverage(selected, outcomes)
    assert (coverage[cat], reasons.get(cat)) == expected
    assert set(reasons.values()) <= set(COVERAGE_REASON_CODES)


def test_reason_codes_are_m1s_seven_then_m2s_three():
    assert COVERAGE_REASON_CODES[7:10] == (
        "semgrep_unavailable",
        "rules_missing",
        "no_supported_files",
    )


def test_languages():
    files = [
        F(rel_path="a.py", language="python", skipped_reason=None),
        F(rel_path="big.py", language="python", skipped_reason="too_large"),
        *[F(rel_path=f"w{n}.js", language="javascript", skipped_reason=None) for n in range(3)],
        F(rel_path="m.dart", language="dart", skipped_reason=None),
        F(rel_path="README.md", language="markdown", skipped_reason=None),
        F(rel_path="main.tf", language=None, skipped_reason=None),
        F(rel_path="huge.go", language="go", skipped_reason="too_large"),
    ]
    langs = compute_languages(
        files, {"a.py"}, {"a.py", "w0.js", "w1.js", "main.tf", "README.md"}, "no_output"
    )
    assert langs["python"] == {
        "files": 1,
        "skipped": 1,
        "scanned": 1,
        "scanners": ["bandit", "semgrep"],
        "status": "ran",
        "reason": None,
    }
    assert langs["javascript"] == {
        "files": 3,
        "skipped": 0,
        "scanned": 2,
        "scanners": ["semgrep"],
        "status": "partial",
        "reason": "no_output",
    }
    assert langs["dart"]["status"] == "not_scanned" and langs["dart"]["reason"] == "no_detector"
    assert langs["other"]["scanned"] == 1 and "markdown" not in langs and "go" not in langs


def test_reason_code_vocabularies_match_the_contract():
    assert len(COVERAGE_REASON_CODES) == 12
    assert COVERAGE_REASON_CODES[-2:] == ("no_framework_detected", "framework_unsupported")
    assert PARTIAL_REASON_CODES == ("framework_unsupported", "no_framework_detected")
    assert NETWORK_REASON_CODES == (
        "probe_off",
        "no_http_service",
        "no_login_page",
        "target_unreachable",
        "cap_reached",
        "time_limit",
        "tls_probe_limited",
        "server_errors",
        "not_applicable",
    )
    assert EMAIL_REASON_CODES == ("records_not_provided", "dns_incomplete")


# --- M3-B20: the analyzer's per-category outcomes and step 6 --------------------------------

RAN_ = O("ran", None, True, True)
NO_SEM = O("skipped", "semgrep_unavailable", True, False)
UNSUP = O("partial", "framework_unsupported", True, True)
NOFW = O("partial", "no_framework_detected", True, True)


def an(**per):
    base = {c: RAN_ for c in ("rate_limit", "mfa", "api_auth", "session", "exposure")}
    return {**base, **per}


def test_analyzer_turns_no_detector_into_ran_and_partial_reasons():
    cov, why = compute_coverage(None, {"bandit": RAN_, "semgrep": NO_SEM}, analyzer=an())
    # Semgrep unavailable: not usable, so the analyzer alone decides.
    assert (cov["rate_limit"], cov["mfa"], cov["api_auth"]) == ("ran", "ran", "ran")
    cov, why = compute_coverage(
        None,
        {"bandit": RAN_, "semgrep": RAN_},
        analyzer=an(rate_limit=UNSUP, mfa=UNSUP, api_auth=UNSUP),
    )
    cats = ("rate_limit", "mfa", "api_auth", "session", "exposure", "email_auth")
    assert {c: (cov[c], why.get(c)) for c in cats} == {
        "rate_limit": ("partial", "framework_unsupported"),
        "mfa": ("partial", "framework_unsupported"),
        "api_auth": ("partial", "framework_unsupported"),
        "session": ("ran", None),
        "exposure": ("ran", None),
        "email_auth": ("n/a", "not_applicable"),
    }
    cov, why = compute_coverage(None, {"bandit": RAN_}, analyzer=an(rate_limit=NOFW))
    assert (cov["rate_limit"], why["rate_limit"]) == ("partial", "no_framework_detected")
    cov, why = compute_coverage(
        None, {"bandit": RAN_}, analyzer=an(rate_limit=O("partial", None, True, True))
    )
    assert cov["rate_limit"] == "partial" and "rate_limit" not in why
    cov, why = compute_coverage(
        None, {"bandit": RAN_}, analyzer=an(mfa=O("skipped", "no_output", True, True))
    )
    assert (cov["mfa"], why["mfa"]) == ("skipped", "no_output")
    cov, _ = compute_coverage(["injection"], {"bandit": RAN_}, analyzer=an())
    assert cov["rate_limit"] == "n/a"


def test_covers_and_old_callers():
    assert covers("analyzer", "session") and not covers("analyzer", "injection")
    assert compute_coverage(None, {"bandit": RAN_, "semgrep": RAN_})[0]["rate_limit"] == "skipped"
