import os
from pathlib import Path, PureWindowsPath

import pytest

from app.scanners import semgrep_rules
from app.scanners.semgrep_rules import load_ruleset, semgrep_rules_status, strip_config_prefix
from tests.script_helpers import load_script

EVAL = "python.lang.security.audit.eval-detected.eval-detected"
DEFAULT = (
    f"rules:\n  - id: {EVAL}\n    languages: [python]\n"
    "  - id: generic.secrets.security.detected-aws-key.detected-aws-key\n"
    "    languages: [regex]\n"
)
NJS = "rules:\n  - id: ajinabraham.njsscan.xss.xss_mustache\n    languages: [javascript]\n"
KNOWN = frozenset({EVAL, "vibescan-test-eval"})


def make_rules(
    tmp_path: Path, *, vendor: bool = True, custom: dict[str, str] | None = None
) -> Path:
    rules = tmp_path / "rules"
    (rules / "custom").mkdir(parents=True)
    (rules / "custom" / "smoke.yaml").write_text(
        "rules:\n  - id: vibescan-smoke-eval\n", encoding="utf-8"
    )
    for name, text in (custom or {}).items():
        (rules / "custom" / name).write_text(text, encoding="utf-8")
    if vendor:
        fr = load_script("fetch_rules")
        fr.write_vendor(
            rules / "vendor",
            {"default": DEFAULT, "nodejsscan": NJS},
            {"default": 2, "nodejsscan": 1},
            dict(fr.PACKS),
        )
    return rules


def test_vendor_packs_only(tmp_path):
    rules = make_rules(tmp_path)
    rs = load_ruleset(rules)
    assert rs.configs == (rules / "vendor" / "default.yaml", rules / "vendor" / "nodejsscan.yaml")
    assert rs.known_ids == {
        EVAL,
        "generic.secrets.security.detected-aws-key.detected-aws-key",
        "ajinabraham.njsscan.xss.xss_mustache",
    }
    assert rs.pack_of["ajinabraham.njsscan.xss.xss_mustache"] == "nodejsscan"
    assert (rs.counts, rs.vendor_ok, rs.rule_count, rs.has_custom) == (
        {"default": 2, "nodejsscan": 1, "custom": 0},
        True,
        3,
        False,
    )


def test_custom_rules_are_sorted_and_smoke_is_excluded(tmp_path):
    rules = make_rules(
        tmp_path, custom={"b.yml": "rules:\n  - id: b-rule\n", "a.yaml": "rules:\n  - id: a-rule\n"}
    )
    rs = load_ruleset(rules)
    assert rs.configs[2:] == (rules / "custom" / "a.yaml", rules / "custom" / "b.yml")
    assert rs.pack_of["a-rule"] == "custom" and "vibescan-smoke-eval" not in rs.known_ids


def test_missing_or_edited_packs_are_not_ok(tmp_path):
    assert load_ruleset(make_rules(tmp_path / "a", vendor=False)).vendor_ok is False
    rules = make_rules(tmp_path / "b")
    with (rules / "vendor" / "default.yaml").open("a", encoding="utf-8") as fh:
        fh.write("# edited\n")
    st = (rules / "vendor" / "default.yaml").stat()  # a later mtime: the cache must re-check
    os.utime(rules / "vendor" / "default.yaml", ns=(st.st_atime_ns, st.st_mtime_ns + 10**9))
    assert load_ruleset(rules).vendor_ok is False
    problems = semgrep_rules_status(rules)["problems"]
    assert "sha256 mismatch for default.yaml (file changed since it was fetched)" in problems


def test_an_unreadable_pack_is_a_problem_not_an_exception(tmp_path):
    rules = make_rules(tmp_path)
    (rules / "vendor" / "default.yaml").write_bytes(b"rules:\n  - id: \xff\xfe\xc3\x28\n")
    ruleset = load_ruleset(rules)
    status = semgrep_rules_status(rules)
    assert ruleset.vendor_ok is False
    assert status["available"] is False
    assert status["problems"]


def test_a_transient_read_error_is_not_cached(tmp_path, monkeypatch):  # review M5
    rules = make_rules(tmp_path)
    fr = semgrep_rules._fetch_rules()
    real = fr.check
    semgrep_rules.vendor_problems.cache_clear()

    def locked(_d):
        raise PermissionError("held by another process")

    monkeypatch.setattr(fr, "check", locked)
    assert semgrep_rules.vendor_problems(rules / "vendor")  # reported as a problem
    monkeypatch.setattr(fr, "check", real)
    assert semgrep_rules.vendor_problems(rules / "vendor") == []  # same mtimes, checked again


def test_rules_status(tmp_path):
    status = semgrep_rules_status(make_rules(tmp_path))
    assert (status["available"], status["rule_count"], status["problems"]) == (True, 3, [])
    assert status["fetched_at"].endswith("Z")
    gone = semgrep_rules_status(make_rules(tmp_path / "x", vendor=False))
    assert gone == {
        "available": False,
        "rule_count": None,
        "fetched_at": None,
        "problems": ["manifest.json is missing (run scripts/fetch_rules.py)"],
    }


def test_vendor_check_is_cached_by_file_mtimes(tmp_path, monkeypatch):
    rules = make_rules(tmp_path)
    calls = []
    real = semgrep_rules._fetch_rules().check
    monkeypatch.setattr(semgrep_rules._fetch_rules(), "check", lambda d: calls.append(d) or real(d))
    semgrep_rules.vendor_problems.cache_clear()
    load_ruleset(rules), load_ruleset(rules)
    assert len(calls) == 1


@pytest.mark.parametrize(
    "raw,expected",
    [
        (f"Users.x.ali.backend.rules.vendor.{EVAL}", EVAL),
        (f"C:.Users.x.ali.backend.rules.vendor.{EVAL}", EVAL),
        (f"rules.vendor.{EVAL}", EVAL),
        ("tmp.pytest-1.rules.vibescan-test-eval", "vibescan-test-eval"),
        (EVAL, EVAL),
    ],
)
def test_strip_config_prefix_finds_the_known_suffix(raw, expected):
    assert strip_config_prefix(raw, KNOWN) == (expected, False)


def test_strip_config_prefix_falls_back_to_a_config_directory():
    assert strip_config_prefix(
        "Users.x.rules.custom.new-rule", KNOWN, [Path("/Users/x/rules/custom")]
    ) == (
        "new-rule",
        False,
    )
    assert strip_config_prefix(
        "C:.Users.x.rules.custom.new-rule", KNOWN, [PureWindowsPath(r"C:\Users\x\rules\custom")]
    ) == ("new-rule", False)


def test_an_unknown_id_is_kept_and_flagged():
    assert strip_config_prefix("foo.bar", KNOWN) == ("foo.bar", True)
    # review M4: the raw check_id may hold a machine path and is never returned as is
    assert strip_config_prefix("Users.me.private.packs.rule-x.rule-x", KNOWN) == (
        "rule-x.rule-x",
        True,
    )
