import itertools

import pytest

from app.findings.dedupe import ExistingRow, combine, dedupe_exact, merge_drafts
from app.findings.schema import FindingDraft
from app.jobs.cancel import CancelToken


def d(
    tool="bandit",
    rule="B608",
    ls=25,
    le=25,
    *,
    category="injection",
    file="app.py",
    severity="medium",
    confidence="medium",
    cwe="CWE-89",
    title="SQL",
) -> FindingDraft:
    return FindingDraft(
        category=category,
        title=title,
        severity=severity,
        confidence=confidence,
        cwe=cwe,
        owasp="A03:2021",
        file=file,
        line_start=ls,
        line_end=le,
        snippet="q",
        source_tool=tool,
        rule_id=rule,
        severity_static=severity,
        evidence={"tool": tool},
    )


def test_dedupe_exact_keeps_the_first():
    first, other = d(title="first"), d(ls=26, le=26)
    assert dedupe_exact([first, d(title="second"), other]) == [first, other]


def test_cross_tool_overlap_merges_without_cwe_equality():
    plan = merge_drafts(
        [], [d(), d("semgrep", "python.x.tainted-sql-string", 24, 26, cwe="CWE-704")]
    )
    assert len(plan.groups) == 1 and plan.groups[0].primary.source_tool == "bandit"
    assert [m.rule_id for m in plan.groups[0].members] == ["python.x.tainted-sql-string"]


def test_same_tool_needs_the_same_line_start():
    assert (
        len(merge_drafts([], [d("semgrep", "r.a", 25, 27), d("semgrep", "r.b", 26, 26)]).groups)
        == 2
    )
    plan = merge_drafts([], [d("semgrep", "r.b"), d("semgrep", "r.a"), d("semgrep", "r.c")])
    assert len(plan.groups) == 1 and plan.groups[0].primary.rule_id == "r.a"


def test_other_category_file_meta_or_fileless_never_merge():
    for b in (d("semgrep", "s", category="exposure"), d("semgrep", "s", file="b.py")):
        assert len(merge_drafts([], [d(), b]).groups) == 2
    meta = [d(category="meta", rule="m1"), d("analyzer", "m2", category="meta")]
    assert len(merge_drafts([], meta).groups) == 2
    assert len(merge_drafts([], [d(file=None), d("semgrep", "s", file=None)]).groups) == 2


def test_primary_does_not_depend_on_input_order():
    drafts = [d("semgrep", "s.z"), d(rule="B608"), d(rule="B102")]
    for perm in itertools.permutations(drafts):
        (group,) = merge_drafts([], list(perm)).groups
        assert (group.primary.source_tool, group.primary.rule_id) == ("bandit", "B102")


def test_an_existing_row_stays_primary():
    row = ExistingRow(
        7,
        "bandit",
        "B608",
        "app.py",
        "injection",
        25,
        25,
        "medium",
        "medium",
        "medium",
        "CWE-89",
        "SQL",
        {"tool": "bandit"},
        "2:" + "a" * 32,
    )
    (group,) = merge_drafts([row], [d("semgrep", "s.a")]).groups
    assert group.primary is row and [m.rule_id for m in group.members] == ["s.a"]
    assert merge_drafts([row], [d(file="b.py")]).groups[0].primary.file == "b.py"


def test_combine_takes_the_max_and_corroborates_across_tools():
    out = combine(
        d(severity="medium", confidence="medium"),
        [d("semgrep", "s.a", severity="high", confidence="low", title="Tainted SQL string")],
        ["2:" + "b" * 32],
    )
    assert (out.severity, out.severity_static, out.confidence, out.cwe) == (
        "high",
        "high",
        "high",
        "CWE-89",
    )
    assert out.evidence["tools"] == ["bandit", "semgrep"]
    assert out.evidence["merged"] == [
        {
            "tool": "semgrep",
            "rule_id": "s.a",
            "fingerprint": "2:" + "b" * 32,
            "severity": "high",
            "title": "Tainted SQL string",
        }
    ]


def test_same_tool_merge_does_not_corroborate_and_cwe_falls_back():
    out = combine(
        d("semgrep", "r.a", cwe=None, confidence="medium"),
        [d("semgrep", "r.b", cwe="CWE-95")],
        ["2:x"],
    )
    assert (out.confidence, out.cwe, out.evidence["tools"]) == ("medium", "CWE-95", ["semgrep"])


def test_combine_into_an_existing_row_appends_to_its_merged_list():
    row = ExistingRow(
        7,
        "bandit",
        "B608",
        "app.py",
        "injection",
        25,
        25,
        "high",
        "high",
        "high",
        "CWE-89",
        "SQL",
        {
            "tool": "bandit",
            "tools": ["bandit"],
            "merged": [
                {
                    "tool": "bandit",
                    "rule_id": "B102",
                    "fingerprint": "2:y",
                    "severity": "low",
                    "title": "Exec",
                }
            ],
        },
        "2:" + "a" * 32,
    )
    out = combine(row, [d("semgrep", "s.a")], ["2:z"])
    assert [m["fingerprint"] for m in out.evidence["merged"]] == [
        "2:y",
        "2:z",
    ] and out.confidence == "high"


class _Stop(Exception):
    pass


def test_cancel_set_mid_merge_stops_the_pairwise_loop():  # review M1
    token = CancelToken()
    calls = 0

    def check():
        nonlocal calls
        calls += 1
        if calls == 3:  # the user cancels while the merge is running
            token.set()
        if token.is_set():
            raise _Stop

    # 2,000 same-tool, same-rule drafts in one file and category: ~2M comparisons, no matches.
    drafts = [d(ls=n, le=n) for n in range(1, 2001)]
    with pytest.raises(_Stop):
        merge_drafts([], drafts, check=check)
    assert calls == 3  # raised on the first check after the cancel, not after the loop


def test_merge_compares_only_within_a_file_and_category():
    calls = 0

    def check():
        nonlocal calls
        calls += 1

    spread = [d(file=f"f{n}.py", ls=n, le=n) for n in range(5000)]
    assert len(merge_drafts([], spread, check=check).groups) == 5000
    assert calls == 0  # one node per bucket: no comparisons at all
