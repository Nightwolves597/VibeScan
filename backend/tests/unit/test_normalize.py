import sys
import time
from pathlib import Path

import pytest

from app.findings import normalize as normalize_mod
from app.findings.normalize import (
    BANDIT_CONFIDENCE,
    BANDIT_SEVERITY,
    MAX_FINDINGS_PER_RULE_FILE,
    MAX_FINDINGS_PER_SCAN,
    humanise,
    lower_confidence,
    normalize_bandit,
    read_context,
    read_contexts,
    relative_file,
    strip_bandit_prefixes,
)
from app.scanners.parsers import BanditIssue


def _issue(**kw) -> BanditIssue:
    base = dict(
        test_id="B608",
        test_name="hardcoded_sql_expressions",
        severity="MEDIUM",
        confidence="LOW",
        text="Possible SQL injection vector through string-based query construction.",
        filename="",
        line_number=3,
        line_range=[3],
        code='3 cur.execute(f"SELECT {x}")\n',
        cwe_id=89,
        more_info="https://bandit.readthedocs.io/en/1.9.4/plugins/b608.html",
    )
    base.update(kw)
    return BanditIssue(**base)


def _write(src: Path, rel: str, lines: list[str]) -> Path:
    p = src / rel
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text("\n".join(lines) + "\n", encoding="utf-8")
    return p


def test_severity_and_confidence_maps():
    assert BANDIT_SEVERITY == {
        "HIGH": "high",
        "MEDIUM": "medium",
        "LOW": "low",
        "UNDEFINED": "info",
    }
    assert BANDIT_CONFIDENCE == {
        "HIGH": "high",
        "MEDIUM": "medium",
        "LOW": "low",
        "UNDEFINED": "low",
    }


def test_read_context_window_and_truncation(tmp_path):
    lines = [f"line {i}" for i in range(1, 41)]
    lines[19] = "x" * 1000  # line 20 is huge
    _write(tmp_path, "a.py", lines)
    ctx = read_context(tmp_path, "a.py", 20, 20, radius=2)
    assert len(ctx) == 5
    assert ctx[0] == "line 18" and ctx[-1] == "line 22"
    assert len(ctx[2]) == 400 and ctx[2].endswith("…")
    assert read_context(tmp_path, "a.py", 1, 1, radius=3) == [
        "line 1",
        "line 2",
        "line 3",
        "line 4",
    ]
    assert read_context(tmp_path, "a.py", 40, 40, radius=3)[-1] == "line 40"


def test_read_context_missing_or_binary_file(tmp_path):
    assert read_context(tmp_path, "nope.py", 1, 1) == []
    (tmp_path / "bin.py").write_bytes(b"\xff\xfe\x00abc\n\x80\n")
    ctx = read_context(tmp_path, "bin.py", 1, 2)
    assert len(ctx) == 2 and all(isinstance(line, str) for line in ctx)


def test_read_context_line_exactly_at_cap_is_not_marked(tmp_path):
    _write(tmp_path, "a.py", ["y" * 400, "z" * 401])
    ctx = read_context(tmp_path, "a.py", 1, 2)
    assert ctx[0] == "y" * 400
    assert len(ctx[1]) == 400 and ctx[1].endswith("…")


def test_read_context_strips_crlf(tmp_path):
    (tmp_path / "w.py").write_bytes(b"one\r\ntwo\r\nthree\r\n")
    assert read_context(tmp_path, "w.py", 2, 2, radius=1) == ["one", "two", "three"]


@pytest.mark.parametrize(
    "rel",
    [
        "../outside.py",
        "pkg/../../outside.py",
        "..\\outside.py",
        "/etc/passwd",
        "C:\\Windows\\win.ini",
        "C:/Windows/win.ini",
        "",
        ".",
        "pkg",
        "a\x00b.py",
    ],
)
def test_read_context_rejects_escaping_or_non_file_paths(tmp_path, rel):
    src = tmp_path / "src"
    (src / "pkg").mkdir(parents=True)
    (tmp_path / "outside.py").write_text("secret\n", encoding="utf-8")
    assert read_context(src, rel, 1, 1) == []


def test_read_context_rejects_absolute_path_even_inside_src(tmp_path):
    p = _write(tmp_path, "a.py", ["one"])
    assert read_context(tmp_path, str(p), 1, 1) == []


def test_read_context_non_positive_or_inverted_range_is_empty(tmp_path):
    _write(tmp_path, "a.py", ["one", "two"])
    assert read_context(tmp_path, "a.py", 0, 0) == []
    assert read_context(tmp_path, "a.py", -3, -1) == []
    assert read_context(tmp_path, "a.py", 2, 1) == []


def test_read_context_stops_reading_after_window(tmp_path, monkeypatch):
    _write(tmp_path, "big.py", [f"line {i}" for i in range(1, 2001)])
    calls = {"n": 0}
    real_open = open

    class Counting:
        def __init__(self, f):
            self._f = f

        def readline(self, *a):
            calls["n"] += 1
            return self._f.readline(*a)

        def __enter__(self):
            return self

        def __exit__(self, *exc):
            self._f.close()
            return False

    monkeypatch.setattr(
        normalize_mod, "open", lambda *a, **k: Counting(real_open(*a, **k)), raising=False
    )
    ctx = read_context(tmp_path, "big.py", 10, 10, radius=2)
    assert ctx == [f"line {i}" for i in range(8, 13)]
    assert calls["n"] <= 12


def test_read_context_huge_single_line_is_bounded(tmp_path):
    (tmp_path / "huge.py").write_bytes(b"a" * (5 * 1024 * 1024) + b"\nsecond\n")
    ctx = read_context(tmp_path, "huge.py", 1, 2)
    assert len(ctx) == 2
    assert len(ctx[0]) == 400 and ctx[0].endswith("…")
    assert ctx[1] == "second"


def test_read_context_multibyte_line_cap_counts_characters(tmp_path):
    (tmp_path / "u.py").write_text("é" * 1000 + "\n", encoding="utf-8")
    [line] = read_context(tmp_path, "u.py", 1, 1)
    assert len(line) == 400 and line.endswith("…")


def test_strip_bandit_prefixes():
    code = "12 import pickle\n13 data = pickle.loads(blob)\n14     return data\n"
    assert strip_bandit_prefixes(code) == [
        "import pickle",
        "data = pickle.loads(blob)",
        "    return data",
    ]
    assert strip_bandit_prefixes("") == []
    assert strip_bandit_prefixes("no prefix here\n") == ["no prefix here"]


@pytest.mark.parametrize(
    "name,expected",
    [
        ("hardcoded_sql_expressions", "Hardcoded SQL expressions"),
        ("subprocess_popen_with_shell_equals_true", "Subprocess popen with shell equals true"),
        ("request_without_timeout", "Request without timeout"),
        ("request_with_no_cert_validation", "Request with no cert validation"),
        ("flask_debug_true", "Flask debug true"),
        ("hashlib", "Hashlib"),
        ("yaml_load", "YAML load"),
        ("hardcoded_bind_all_interfaces", "Hardcoded bind all interfaces"),
    ],
)
def test_humanise(name, expected):
    assert humanise(name) == expected


def test_lower_confidence_steps():
    assert lower_confidence("high") == "medium"
    assert lower_confidence("medium") == "low"
    assert lower_confidence("low") == "low"


def test_relative_file_inside_and_outside_src(tmp_path):
    src = tmp_path / "src"
    (src / "pkg").mkdir(parents=True)
    assert relative_file(str(src / "pkg" / "a.py"), src) == "pkg/a.py"
    assert relative_file("pkg\\c.py", src) == "pkg/c.py"
    assert relative_file("./pkg/d.py", src) == "pkg/d.py"
    # Outside src: keep only the basename (never leak a host path into a finding).
    assert relative_file("/elsewhere/b.py", src) == "b.py"
    assert relative_file("C:\\Users\\x\\e.py", src) == "e.py"
    assert relative_file("../up/f.py", src) == "f.py"
    assert relative_file("", src) == ""


def test_normalize_full_draft(tmp_path):
    src = tmp_path / "src"
    _write(src, "db.py", ["import sqlite3", "", 'cur.execute(f"SELECT {x}")', "pass"])
    issue = _issue(filename=str(src / "db.py"))
    [d] = normalize_bandit([issue], src)
    assert d.category == "injection"
    assert d.title == "Hardcoded SQL expressions"
    assert d.severity == "medium" and d.severity_static == "medium"
    assert d.confidence == "low"
    assert d.cwe == "CWE-89"
    assert d.owasp == "A03:2021"
    assert d.file == "db.py"
    assert d.line_start == 3 and d.line_end == 3
    assert d.snippet == 'cur.execute(f"SELECT {x}")'
    assert d.context == ["import sqlite3", "", 'cur.execute(f"SELECT {x}")', "pass"]
    assert d.evidence == {
        "tool": "bandit",
        "test_id": "B608",
        "more_info": "https://bandit.readthedocs.io/en/1.9.4/plugins/b608.html",
    }
    assert d.remediation.startswith("Possible SQL injection") and "See: https://" in d.remediation
    assert d.source_tool == "bandit" and d.rule_id == "B608"


def test_normalize_line_range_cwe_none_and_blacklist_title(tmp_path):
    src = tmp_path / "src"
    _write(src, "u.py", [f"l{i}" for i in range(1, 30)])
    issue = _issue(
        test_id="B301",
        test_name="blacklist",
        filename=str(src / "u.py"),
        cwe_id=None,
        line_number=13,
        line_range=[12, 14],
        text="Pickle and modules that wrap it can be unsafe when used to deserialize untrusted data, possible security issue.",
        code="12 a\n13 b = pickle.loads(x)\n14 c\n",
    )
    [d] = normalize_bandit([issue], src)
    assert d.category == "payload_svg"
    assert d.cwe is None
    assert d.line_start == 12 and d.line_end == 14
    assert (
        d.title
        == "Pickle and modules that wrap it can be unsafe when used to deserialize untrusted data"
    )
    assert d.snippet == "a\nb = pickle.loads(x)\nc"


def test_normalize_jwt_and_b311_context_rules(tmp_path):
    src = tmp_path / "src"
    _write(src, "config.py", ['JWT_SECRET = "secret123"', "x = 1"])
    _write(src, "auth.py", ["token = str(random.random())", "dice = random.randint(1, 6)"])
    jwt = _issue(
        test_id="B105",
        test_name="hardcoded_password_string",
        severity="LOW",
        confidence="MEDIUM",
        filename=str(src / "config.py"),
        cwe_id=259,
        line_number=1,
        line_range=[1],
        code='1 JWT_SECRET = "secret123"\n',
    )
    tok = _issue(
        test_id="B311",
        test_name="blacklist",
        severity="LOW",
        confidence="HIGH",
        filename=str(src / "auth.py"),
        cwe_id=330,
        line_number=1,
        line_range=[1],
        code="1 token = str(random.random())\n",
    )
    dice = _issue(
        test_id="B311",
        test_name="blacklist",
        severity="LOW",
        confidence="HIGH",
        filename=str(src / "auth.py"),
        cwe_id=330,
        line_number=2,
        line_range=[2],
        code="2 dice = random.randint(1, 6)\n",
    )
    out = normalize_bandit([jwt, tok, dice], src)
    assert [d.category for d in out] == ["jwt", "session", "session"]
    assert out[1].severity == "low"
    assert out[2].severity == "info"
    assert out[2].severity_static == "info"


def test_normalize_b311_downgrade_does_not_touch_other_rules(tmp_path):
    src = tmp_path / "src"
    _write(src, "a.py", ["dice = 1"])
    other = _issue(
        test_id="B608",
        severity="MEDIUM",
        filename=str(src / "a.py"),
        line_number=1,
        line_range=[1],
        code="1 dice = 1\n",
    )
    [d] = normalize_bandit([other], src)
    assert d.severity == "medium" and d.severity_static == "medium"


def test_normalize_path_based_confidence_drop(tmp_path):
    src = tmp_path / "src"
    for rel in (
        "tests/test_db.py",
        "fixtures/x.py",
        "app/settings/dev.py",
        "a_test.py",
        "src/db.py",
    ):
        _write(src, rel, ['cur.execute(f"SELECT {x}")'])
    issues = [
        _issue(filename=str(src / rel), confidence="HIGH", line_number=1, line_range=[1])
        for rel in (
            "tests/test_db.py",
            "fixtures/x.py",
            "app/settings/dev.py",
            "a_test.py",
            "src/db.py",
        )
    ]
    out = normalize_bandit(issues, src)
    assert [d.confidence for d in out] == ["medium", "medium", "medium", "medium", "high"]


def test_normalize_relativises_unicode_src_path(tmp_path):
    src = tmp_path / "Ümer Waheed" / "ws" / "src"
    _write(src, "pkg/db.py", ['cur.execute(f"SELECT {x}")'])
    [d] = normalize_bandit(
        [_issue(filename=str(src / "pkg" / "db.py"), line_number=1, line_range=[1])], src
    )
    assert d.file == "pkg/db.py"
    assert d.context == ['cur.execute(f"SELECT {x}")']


def test_normalize_caps_snippet_lines_and_width(tmp_path):
    src = tmp_path / "src"
    _write(src, "big.py", ["x = 1"] * 40)
    code = "".join(f"{i} {'y' * 900}\n" for i in range(1, 31))
    [d] = normalize_bandit(
        [_issue(filename=str(src / "big.py"), code=code, line_number=1, line_range=[1, 30])], src
    )
    lines = d.snippet.split("\n")
    assert len(lines) == 20
    assert all(len(line) <= 400 for line in lines)


@pytest.mark.parametrize("line_number", [0, -1])
def test_normalize_unknown_line_number_has_no_lines_and_no_context(tmp_path, line_number):
    src = tmp_path / "src"
    _write(src, "a.py", ["one", "two", "three"])
    issue = _issue(
        filename=str(src / "a.py"), line_number=line_number, line_range=[line_number], code=""
    )
    [d] = normalize_bandit([issue], src)
    assert d.line_start is None and d.line_end is None
    assert d.context == []
    assert d.file == "a.py"


def test_normalize_unknown_line_number_does_not_read_the_file(tmp_path, monkeypatch):
    src = tmp_path / "src"
    _write(src, "a.py", ["one"])

    def boom(*a, **k):
        raise AssertionError("file must not be read")

    monkeypatch.setattr(normalize_mod, "read_context", boom)
    [d] = normalize_bandit([_issue(filename=str(src / "a.py"), line_number=0, line_range=[0])], src)
    assert d.context == []


def test_normalize_ignores_non_positive_entries_in_line_range(tmp_path):
    src = tmp_path / "src"
    _write(src, "a.py", ["one", "two", "three"])
    issue = _issue(filename=str(src / "a.py"), line_number=2, line_range=[0, 2, 3])
    [d] = normalize_bandit([issue], src)
    assert d.line_start == 2 and d.line_end == 3


def test_normalize_path_outside_src_keeps_basename_and_flags_evidence(tmp_path):
    src = tmp_path / "src"
    src.mkdir()
    # A same-named file inside src must NOT be picked up as context for the outside path.
    _write(src, "evil.py", ["inside src"])
    _write(tmp_path, "evil.py", ["outside src"])
    issue = _issue(filename=str(tmp_path / "evil.py"), line_number=1, line_range=[1])
    [d] = normalize_bandit([issue], src)
    assert d.file == "evil.py"
    assert d.evidence["path_outside_src"] is True
    assert d.evidence["tool"] == "bandit" and d.evidence["test_id"] == "B608"
    assert d.context == []
    assert str(tmp_path) not in (d.file or "")


def test_normalize_inside_src_has_no_outside_flag(tmp_path):
    src = tmp_path / "src"
    _write(src, "a.py", ["one"])
    [d] = normalize_bandit([_issue(filename=str(src / "a.py"), line_number=1, line_range=[1])], src)
    assert "path_outside_src" not in d.evidence


def test_normalize_missing_file_yields_empty_context_not_error(tmp_path):
    src = tmp_path / "src"
    src.mkdir()
    [d] = normalize_bandit([_issue(filename=str(src / "gone.py"))], src)
    assert d.file == "gone.py" and d.context == []


def test_normalize_title_falls_back_when_text_and_name_are_empty(tmp_path):
    src = tmp_path / "src"
    src.mkdir()
    issue = _issue(test_id="B999", test_name="", text="", more_info="", filename=str(src / "a.py"))
    [d] = normalize_bandit([issue], src)
    assert d.title == "B999"
    assert d.remediation == ""


def test_read_context_caps_window_for_huge_range(tmp_path, monkeypatch):
    _write(tmp_path, "big.py", [f"line {i}" for i in range(1, 5001)])
    calls = {"n": 0}
    real_open = open

    class Counting:
        def __init__(self, f):
            self._f = f

        def readline(self, *a):
            calls["n"] += 1
            return self._f.readline(*a)

        def __enter__(self):
            return self

        def __exit__(self, *exc):
            self._f.close()
            return False

    monkeypatch.setattr(
        normalize_mod, "open", lambda *a, **k: Counting(real_open(*a, **k)), raising=False
    )
    ctx = read_context(tmp_path, "big.py", 100, 10_000_000)
    assert len(ctx) == normalize_mod.MAX_CONTEXT_LINES == 200
    assert ctx[0] == "line 90"
    assert calls["n"] <= 300


def test_normalize_huge_line_range_caps_context_but_keeps_line_end(tmp_path):
    src = tmp_path / "src"
    _write(src, "big.py", [f"line {i}" for i in range(1, 5001)])
    issue = _issue(filename=str(src / "big.py"), line_number=1, line_range=[1, 10_000_000])
    [d] = normalize_bandit([issue], src)
    assert len(d.context) <= 200
    assert d.line_start == 1 and d.line_end == 10_000_000


def test_normalize_dotdot_in_absolute_path_is_outside_src(tmp_path):
    src = tmp_path / "src"
    _write(src, "sub/keep.py", ["inside"])
    _write(tmp_path, "x.py", ["outside"])
    issue = _issue(filename=str(src / "sub" / ".." / ".." / "x.py"), line_number=1, line_range=[1])
    [d] = normalize_bandit([issue], src)
    assert d.file == "x.py"
    assert d.evidence["path_outside_src"] is True
    assert d.context == []
    assert relative_file(str(src / "sub" / ".." / "sub" / "keep.py"), src) == "sub/keep.py"


@pytest.mark.skipif(sys.platform == "win32", reason="symlinks need privileges on Windows")
def test_read_context_does_not_follow_symlink_out_of_src(tmp_path):
    src = tmp_path / "src"
    src.mkdir()
    outside = tmp_path / "outside.py"
    outside.write_text("secret\n", encoding="utf-8")
    (src / "link.py").symlink_to(outside)
    assert read_context(src, "link.py", 1, 1) == []


def test_normalize_category_regexes_see_only_capped_code_line(tmp_path):
    src = tmp_path / "src"
    _write(src, "a.py", ["x = 1"])
    code = f"1 {'a' * 500} token\n"
    issue = _issue(
        test_id="B311",
        test_name="blacklist",
        severity="LOW",
        filename=str(src / "a.py"),
        cwe_id=330,
        line_number=1,
        line_range=[1],
        code=code,
    )
    [d] = normalize_bandit([issue], src)
    assert d.severity == "info"


def test_low_confidence_path_matches_root_level_test_files_and_conftest():
    from app.findings.normalize import LOW_CONFIDENCE_PATH

    for rel in ("test_app.py", "conftest.py", "pkg/test_app.py", "pkg/conftest.py", "a_test.py"):
        assert LOW_CONFIDENCE_PATH.search(rel), rel
    for rel in ("latest_app.py", "contest.py", "app.py", "pkg/attest_x.py", "src/db.py"):
        assert not LOW_CONFIDENCE_PATH.search(rel), rel


# --- bounded output, one read per file, cancellation (C1) ---------------------------------------


def _assert_issues(filename: str, count: int, *, test_id: str = "B101") -> list[BanditIssue]:
    return [
        _issue(
            test_id=test_id,
            test_name="assert_used",
            severity="LOW",
            confidence="HIGH",
            filename=filename,
            line_number=n,
            line_range=[n],
            code=f"{n} assert x\n",
            cwe_id=703,
        )
        for n in range(1, count + 1)
    ]


def test_normalize_caps_findings_per_rule_and_file_and_adds_one_meta_note(tmp_path):
    src = tmp_path / "src"
    _write(src, "big.py", ["assert x"] * 20000)
    issues = _assert_issues(str(src / "big.py"), 20000)
    started = time.perf_counter()
    out = normalize_bandit(issues, src)
    elapsed = time.perf_counter() - started
    assert elapsed < 3.0, f"normalise took {elapsed:.2f}s"
    b101 = [d for d in out if d.rule_id == "B101"]
    meta = [d for d in out if d.category == "meta"]
    assert len(b101) == MAX_FINDINGS_PER_RULE_FILE == 200
    assert len(meta) == 1 and out[-1] is meta[0]
    assert meta[0].title == "19800 more findings not shown (limit reached)"
    assert meta[0].severity == "info" and meta[0].file is None
    assert meta[0].evidence["dropped"] == 19800 and meta[0].evidence["kept"] == 200
    assert meta[0].evidence["top_dropped"] == [
        {"rule_id": "B101", "file": "big.py", "dropped": 19800}
    ]
    assert all(d.context for d in b101)  # the kept findings still carry their context


def test_normalize_under_the_caps_adds_no_meta_note(tmp_path):
    src = tmp_path / "src"
    _write(src, "a.py", ["assert x"] * 200)
    out = normalize_bandit(_assert_issues(str(src / "a.py"), 200), src)
    assert len(out) == 200 and not [d for d in out if d.category == "meta"]


def test_normalize_caps_the_whole_scan_keeping_the_most_severe(tmp_path):
    src = tmp_path / "src"
    issues: list[BanditIssue] = []
    for n in range(30):  # 30 files x 200 low findings = 6000 > 5000
        _write(src, f"f{n}.py", ["assert x"] * 200)
        issues += _assert_issues(str(src / f"f{n}.py"), 200)
    high = _assert_issues(str(src / "f29.py"), 1, test_id="B602")[0]
    high.severity = "HIGH"
    issues.append(high)  # last in Bandit's order, but must survive the cut
    out = normalize_bandit(issues, src)
    findings = [d for d in out if d.category != "meta"]
    assert len(findings) == MAX_FINDINGS_PER_SCAN == 5000
    assert any(d.rule_id == "B602" for d in findings)
    [meta] = [d for d in out if d.category == "meta"]
    assert meta.title == "1001 more findings not shown (limit reached)"


def test_normalize_reads_each_file_once_and_keeps_per_finding_windows(tmp_path, monkeypatch):
    src = tmp_path / "src"
    _write(src, "a.py", [f"line {i}" for i in range(1, 101)])
    _write(src, "b.py", [f"b line {i}" for i in range(1, 11)])
    issues = [
        _issue(filename=str(src / "a.py"), line_number=n, line_range=[n], code=f"{n} x\n")
        for n in (5, 50, 52, 95)
    ] + [_issue(filename=str(src / "b.py"), line_number=3, line_range=[3], code="3 y\n")]
    opened: list[str] = []
    real_open = open

    def counting_open(path, *a, **k):
        opened.append(Path(path).name)
        return real_open(path, *a, **k)

    monkeypatch.setattr("builtins.open", counting_open)
    out = normalize_bandit(issues, src)
    monkeypatch.undo()
    assert sorted(opened) == ["a.py", "b.py"]
    assert [d.context[0] for d in out] == ["line 1", "line 40", "line 42", "line 85", "b line 1"]
    assert out[0].context[-1] == "line 15" and out[3].context[-1] == "line 100"
    assert out[4].context[-1] == "b line 10"
    for d, n in zip(out[:4], (5, 50, 52, 95), strict=True):
        assert d.context == read_context(src, "a.py", n, n)


def test_read_contexts_returns_same_windows_as_single_reads(tmp_path):
    _write(tmp_path, "a.py", [f"l{i}" for i in range(1, 60)])
    ranges = [(1, 1), (30, 32), (31, 31), (58, 59), (200, 201), (0, 0)]
    batch = read_contexts(tmp_path, "a.py", ranges)
    assert batch == [read_context(tmp_path, "a.py", a, b) for a, b in ranges]
    assert batch[4] == [] and batch[5] == []


def test_normalize_runs_the_check_every_200_items_and_propagates_its_exception(tmp_path):
    src = tmp_path / "src"
    _write(src, "a.py", ["assert x"] * 200)
    issues = [
        _issue(
            test_id=f"B9{n:02d}",
            filename=str(src / "a.py"),
            line_number=1,
            line_range=[1],
            code="1 x\n",
        )
        for n in range(1000)
    ]
    calls = {"n": 0}

    def check() -> None:
        calls["n"] += 1

    normalize_bandit(issues, src, check=check)
    assert calls["n"] >= 2 * (1000 // 200)  # the cap loop and the build loop both check

    class Stop(Exception):
        pass

    def stop() -> None:
        raise Stop

    with pytest.raises(Stop):
        normalize_bandit(issues, src, check=stop)
