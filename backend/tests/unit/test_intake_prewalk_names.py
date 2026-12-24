import dataclasses

import pytest

from app.intake.limits import Limits
from app.intake.prewalk import (
    NESTED_ARCHIVE_SUFFIXES,
    SKIP_DIR_NAMES,
    WINDOWS_RESERVED,
    PrewalkResult,
    UploadRejected,
    check_name,
    normalise_name,
)

LIMITS = Limits(
    max_upload_bytes=200 * 1024 * 1024,
    max_declared_bytes=500 * 1024 * 1024,
    max_entries=20_000,
    max_file_bytes=25 * 1024 * 1024,
    max_ratio=100,
    max_depth=32,
    max_path_chars=240,
)


@pytest.mark.parametrize(
    ("raw", "expected"),
    [
        ("src\\app.py", "src/app.py"),
        ("./a//b/./c.py", "a/b/c.py"),
        ("/abs.py", "abs.py"),
        ("dir/", "dir"),
        ("src\\\\lib\\util.py", "src/lib/util.py"),
        ("", ""),
        ("./", ""),
    ],
)
def test_normalise_name(raw, expected):
    assert normalise_name(raw) == expected


@pytest.mark.parametrize(
    "raw",
    [
        "../evil.py",
        "a/../../evil.py",
        "src/../../../etc/passwd",
        "/etc/passwd",
        "C:\\Windows\\win.ini",
        "c:relative.py",
        "\\\\server\\share\\x.py",
        "//server/share/x.py",
        "..\\evil.py",
        # added in I-03 self-review: forms the brief did not list
        "./../evil.py",
        "a\\..\\..\\evil.py",
        "a/./../../evil.py",
        "\\\\?\\C:\\x.py",
        "\\\\.\\pipe\\x",
        "a/b/../..",
        "..",
        "/",
        "\\",
        "a/C:/evil.py",
        "a\\d:evil.py",
        "..\x00/evil.py",
        "a\x01/../evil.py",
        "a/..\x00foo/b.py",
        "\x00/etc/passwd",
    ],
)
def test_check_name_rejects_escapes(raw):
    with pytest.raises(UploadRejected) as exc:
        check_name(raw, LIMITS)
    assert exc.value.reason == "path_escape"
    assert exc.value.code == "archive_rejected"
    assert exc.value.message and exc.value.hint


def test_check_name_depth_limit():
    ok = "/".join(["d"] * 31 + ["f.py"])  # 32 components
    too_deep = "/".join(["d"] * 32 + ["f.py"])  # 33 components
    assert check_name(ok, LIMITS) is None
    with pytest.raises(UploadRejected) as exc:
        check_name(too_deep, LIMITS)
    assert exc.value.reason == "too_deep"


@pytest.mark.parametrize(
    ("raw", "reason"),
    [
        ("a\x01b.py", "control_char"),
        ("src/na\x7fme.py", "control_char"),
        ("NUL.txt", "windows_reserved"),
        ("src/com1.js", "windows_reserved"),
        ("LPT9", "windows_reserved"),
        ("aux/x.py", "windows_reserved"),
        ("readme.", "trailing_dot_space"),
        ("notes /x.py", "trailing_dot_space"),
        ("a" * 256 + ".py", "component_too_long"),
        ("/".join(["abcdefghij"] * 24) + "/x.py", "path_too_long"),
        ("node_modules/x/index.js", "skipped_dir:node_modules"),
        ("src/.git/config", "skipped_dir:.git"),
        ("web/dist/bundle.js", "skipped_dir:dist"),
        ("ios/Pods/x.m", "skipped_dir:Pods"),
        ("app.min.js", "skipped_suffix"),
        ("types.d.ts", "skipped_suffix"),
        ("static/app.js.map", "skipped_suffix"),
        ("vendor/lib.jar", "nested_archive"),
        ("data.tar.gz", "nested_archive"),
        ("inner.zip", "nested_archive"),
        ("pkg.whl", "nested_archive"),
        # added in I-03 self-review
        ("NUL .txt", "windows_reserved"),
        ("a/.. /b.py", "trailing_dot_space"),
        ("a/... /b.py", "trailing_dot_space"),
        ("a\x00b.py", "control_char"),
        ("ab:stream.py", "skipped_colon"),
    ],
)
def test_check_name_skip_reasons(raw, reason):
    assert check_name(raw, LIMITS) == reason


@pytest.mark.parametrize(
    "raw",
    [
        "src/app.py",
        "build.py",
        "src/mybuild/x.py",
        "src\\windows\\style.py",
        "./leading/dot.py",
        "config.py",
        "src/café/naïve.py",
        "/".join(["abcdefghij"] * 21) + "/x.py",
        "build",
        "src/build",
        "a..b/c..d.py",
        ".hidden/..cfg",
    ],
)
def test_check_name_accepts(raw):
    assert check_name(raw, LIMITS) is None


def test_component_of_255_chars_accepted_when_path_limit_allows():
    # The brief listed this under the default limits, but 255 > max_path_chars (240), so the
    # path-length rule rightly wins there; the component rule itself allows exactly 255.
    roomy = dataclasses.replace(LIMITS, max_path_chars=1000)
    assert check_name("a" * 255, roomy) is None
    assert check_name("a" * 255, LIMITS) == "path_too_long"
    assert check_name("a" * 256, roomy) == "component_too_long"


def test_path_too_long_respects_limits():
    tight = dataclasses.replace(LIMITS, max_path_chars=10)
    assert check_name("short.py", tight) is None
    assert check_name("a_bit_longer.py", tight) == "path_too_long"


def test_upload_rejected_defaults_and_overrides():
    err = UploadRejected("too_many_files")
    assert err.reason == "too_many_files"
    assert "too many files" in err.message.lower()
    assert "node_modules" in err.hint
    custom = UploadRejected("too_deep", "custom message", "custom hint")
    assert (custom.message, custom.hint) == ("custom message", "custom hint")
    unknown = UploadRejected("weird_reason")
    assert "weird_reason" in unknown.message


def test_prewalk_result_defaults():
    pre = PrewalkResult()
    assert pre.entries == [] and pre.skipped == [] and pre.nested_archives == []
    assert pre.declared_bytes == 0 and pre.entry_count == 0


def test_contract_constants():
    assert {
        "node_modules",
        ".git",
        ".venv",
        "venv",
        "site-packages",
        "dist",
        "build",
        ".next",
        ".nuxt",
        ".svelte-kit",
        "coverage",
        "__pycache__",
        ".dart_tool",
        "Pods",
        "target",
        "bin",
        "obj",
    } == SKIP_DIR_NAMES
    assert "COM1" in WINDOWS_RESERVED and "LPT9" in WINDOWS_RESERVED and "NUL" in WINDOWS_RESERVED
    assert ".7z" in NESTED_ARCHIVE_SUFFIXES and ".rar" in NESTED_ARCHIVE_SUFFIXES


@pytest.mark.parametrize(
    "name",
    [
        "node_modules/" + "/".join(f"d{i}" for i in range(40)) + "/x.js",  # deeper than max_depth
        "node_modules/pkg/CON.js",
        "node_modules/pkg/ab:c.js",
        "node_modules/pkg/what?.js",
        "node_modules/pkg/ctl\x01.js",
        "node_modules/pkg/" + "n" * 300 + ".js",
        "node_modules/pkg/trailing.",
        "node_modules/pkg/caf\udce9.js",
        "a/" + "b/" * 30 + "node_modules/" + "c/" * 30 + "x.js",
    ],
)
def test_skipped_parent_directory_wins_over_every_other_name_rule(name):
    assert check_name(name, LIMITS) == "skipped_dir:node_modules"


def test_escape_check_still_runs_before_the_skipped_directory_rule():
    with pytest.raises(UploadRejected) as exc:
        check_name("node_modules/../../evil.js", LIMITS)
    assert exc.value.reason == "path_escape"


def test_deep_path_without_a_skipped_parent_is_still_too_deep():
    with pytest.raises(UploadRejected) as exc:
        check_name("/".join(f"d{i}" for i in range(40)) + "/x.js", LIMITS)
    assert exc.value.reason == "too_deep"


@pytest.mark.parametrize(
    "name",
    ["what?.md", "a|b.txt", "dir/star*.py", 'q"uote.py', "lt<gt>.py", "docs/a?b/readme.md"],
)
def test_windows_illegal_characters_are_skipped(name):
    assert check_name(name, LIMITS) == "windows_illegal_char"


@pytest.mark.parametrize(
    "name",
    [
        "CONIN$",
        "conout$.txt",
        "src/CONIN$.log",
        "COM¹.txt",
        "LPT²",
        "dir/com³.py",
        "NUL .txt",
    ],
)
def test_extended_windows_reserved_names_are_skipped(name):
    assert check_name(name, LIMITS) == "windows_reserved"


@pytest.mark.parametrize("name", ["COM0.txt", "COM⁴.txt", "console.py", "CONIN.txt", "a/b.py"])
def test_near_miss_names_are_accepted(name):
    assert check_name(name, LIMITS) is None
