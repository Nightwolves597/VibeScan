from app.findings.dedupe import combine, same_issue
from app.findings.schema import FindingDraft


def d(tool, rule, start, end=None, cat="exposure", file="app.py", **evidence):
    return FindingDraft(
        category=cat,
        title=rule,
        severity="high",
        confidence="medium",
        cwe=None,
        owasp=None,
        file=file,
        line_start=start,
        line_end=end or start,
        snippet="",
        evidence=evidence,
        source_tool=tool,
        rule_id=rule,
    )


def test_analyzer_merges_only_on_the_same_start_line():
    assert same_issue(d("bandit", "B104", 151), d("analyzer", "vibescan.exposure.debug_mode", 151))
    assert not same_issue(
        d("semgrep", "x", 50, 90, cat="rate_limit"),
        d("analyzer", "vibescan.rate_limit.login_unlimited", 59, 60, cat="rate_limit"),
    )
    assert same_issue(
        d("analyzer", "vibescan.exposure.debug_mode", 151),
        d("analyzer", "vibescan.exposure.bind_all_interfaces", 151),
    )
    assert not same_issue(d("analyzer", "a", 5, cat="session"), d("bandit", "b", 5, cat="exposure"))
    assert same_issue(
        d("bandit", "B1", 10, 20), d("semgrep", "s", 15, 25)
    )  # two scanners: overlap still merges


def test_combine_unions_route_ids():
    p = d("bandit", "B104", 151)
    out = combine(
        p,
        [
            d("analyzer", "r1", 151, route_ids=["rt_b"]),
            d("analyzer", "r2", 151, route_ids=["rt_a", "rt_b"]),
        ],
        ["fp1", "fp2"],
    )
    assert out.evidence["route_ids"] == ["rt_a", "rt_b"] and out.evidence["tools"] == [
        "analyzer",
        "bandit",
    ]
    assert "route_ids" not in combine(p, [d("semgrep", "s", 151)], ["fp"]).evidence
