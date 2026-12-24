import json
import re
from types import SimpleNamespace

from app.findings.fingerprint import (
    FpItem,
    assign_fingerprints,
    base_key,
    content_key,
    is_v1,
    is_v2,
    item_from_row,
    row_fingerprints,
)

FP_RE = re.compile(r"^2:[0-9a-f]{32}(\.[0-9a-f]{8}(\.\d+)?)?$")


def at(
    line: int,
    code: str = "cur.execute(q)",
    *,
    before: str = "def f():",
    after: str = "return rows",
    tool: str = "bandit",
    rule: str = "B608",
    file: str | None = "app.py",
    **kw,
) -> FpItem:
    first = max(1, line - 10)
    ctx = ("# pad",) * (line - first - 1) + (before, code, after)
    return FpItem(tool, rule, file, line, line, ctx, code, **kw)


def test_moving_code_keeps_the_fingerprint():
    assert assign_fingerprints([at(30)]) == assign_fingerprints([at(80)])


def test_indentation_only_changes_keep_it_and_edits_change_it():
    assert assign_fingerprints([at(30)]) == assign_fingerprints([at(30, "    cur.execute(q)")])
    assert assign_fingerprints([at(30)]) != assign_fingerprints([at(30, "cur.execute(q2)")])


def test_two_identical_matches_get_distinct_neighbour_suffixes():
    a, b = assign_fingerprints([at(10, before="a = 1"), at(40, before="b = 2")])
    assert a != b and base_key(a) == base_key(b) and a.count(".") == b.count(".") == 1


def test_identical_neighbours_fall_back_to_ordinals_by_line():
    late, early = assign_fingerprints([at(40), at(10)])
    assert early.count(".") == 1 and late == early + ".1"


def test_format_and_length():
    fps = assign_fingerprints([at(12), at(20), at(33), at(9, tool="semgrep", rule="x.y")])
    assert all(FP_RE.match(fp) and len(fp) <= 46 and fp.count(":") == 1 and is_v2(fp) for fp in fps)
    assert is_v1("a" * 40) and not is_v1("fp1") and not is_v2("a" * 40)


def test_tool_rule_and_file_are_in_the_key():
    base = assign_fingerprints([at(5)])
    assert base != assign_fingerprints([at(5, tool="semgrep")])
    assert base != assign_fingerprints([at(5, rule="B102")])
    assert base != assign_fingerprints([at(5, file="other.py")])


def test_analyzer_meta_rows_key_on_kind_and_path():
    one = FpItem(
        "analyzer", "vibescan.meta.x", "a.zip", None, None, (), "", "nested_archive", "a.zip"
    )
    two = FpItem(
        "analyzer",
        "vibescan.meta.x",
        "a.zip",
        None,
        None,
        (),
        "",
        "quarantined_scanner_config",
        "a.zip",
    )
    assert assign_fingerprints([one]) != assign_fingerprints([two])


def test_snippet_is_used_without_context_and_content_key_ignores_file_and_lines():
    no_ctx = FpItem("bandit", "B608", "app.py", 30, 30, (), "cur.execute(q)")
    assert assign_fingerprints([no_ctx]) == assign_fingerprints([at(30)])  # same matched text
    assert content_key(no_ctx) == content_key(at(77, file="moved.py"))
    assert content_key(at(5, file=None)) is None


def test_a_v1_row_is_recomputed_from_its_stored_context_and_v2_rows_are_kept():
    item = at(30)
    row = SimpleNamespace(
        id=1,
        fingerprint="b" * 40,
        source_tool="bandit",
        rule_id="B608",
        file="app.py",
        line_start=30,
        line_end=30,
        context_json=json.dumps(list(item.context)),
        snippet=item.snippet,
        evidence_json="{}",
    )
    kept = SimpleNamespace(**{**vars(row), "id": 2, "fingerprint": "2:" + "c" * 32})
    opaque = SimpleNamespace(**{**vars(row), "id": 3, "fingerprint": "fp1"})
    assert item_from_row(row) == item
    assert row_fingerprints([row, kept, opaque]) == {
        1: assign_fingerprints([item])[0],
        2: "2:" + "c" * 32,
        3: "fp1",
    }
