"""Rule table, remediation text and finding drafts: spec §8 is the golden source."""

import hashlib
import re
import string
from pathlib import Path

import pytest

from app.email.model import Issue
from app.email.rules import (
    PLACEHOLDERS,
    RULES,
    SEE_ALLOWLIST,
    confidence_for,
    render,
    subject_of,
    to_draft,
)

SPEC = (
    Path(__file__).resolve().parents[4]
    / "docs"
    / "superpowers"
    / "specs"
    / "2026-11-04-vibescan-m6-email-module-design.md"
)


def spec_section(start, end):
    text = SPEC.read_text("utf-8")
    return text.split(start, 1)[1].split(end, 1)[0]


def spec_rows():
    rows = []
    for line in spec_section("### 8.3 Rule table", "### 8.4").splitlines():
        if line.startswith("| `") and "." in line.split("`")[1]:
            cells = [c.strip() for c in line.strip("|").split("|")]
            rows.append(
                (cells[0].strip("`"), cells[1], cells[2], f"CWE-{cells[3]}", cells[4].strip("`"))
            )
    return rows


def spec_templates():
    blocks = re.findall(r"```text\n(.*?)```", spec_section("### 8.4", "### 8.5"), re.S)
    parts = re.split(r"^== (\S+) ==\n", "".join(blocks), flags=re.M)
    return {parts[i]: parts[i + 1].strip("\n") for i in range(1, len(parts), 2)}


def test_the_table_is_the_spec_table():
    assert [(r.id, r.severity, r.confidence, r.cwe, r.title) for r in RULES.values()] == spec_rows()
    assert len(RULES) == 53
    assert all(key == rule.id for key, rule in RULES.items())


def test_remediation_is_the_spec_text_verbatim():
    templates = spec_templates()
    assert set(templates) == set(RULES)
    assert {k: r.remediation for k, r in RULES.items()} == templates


def test_templates_have_why_fix_known_placeholders_and_allowlisted_links():
    for rule in RULES.values():
        paragraphs = [p for p in rule.remediation.split("\n\n") if p.strip()]
        assert len(paragraphs) >= 2, rule.id
        names = {f for _, f, _, _ in string.Formatter().parse(rule.title + rule.remediation) if f}
        assert names <= PLACEHOLDERS, rule.id
        last = rule.remediation.splitlines()[-1]
        if last.startswith("See: "):
            assert last[5:].startswith(SEE_ALLOWLIST), rule.id


def test_draft_shape():
    issue = Issue(
        "spf.all_pass", "shop.dev", "spf", "shop.dev", {}, "v=spf1 +all", source="nslookup"
    )
    d = to_draft(issue, query={"rcode": "NOERROR", "ms": 3, "resolver": "127.0.0.1"})
    assert (d.category, d.severity, d.severity_static, d.confidence, d.cwe, d.owasp) == (
        "email_auth",
        "critical",
        "critical",
        "high",
        "CWE-290",
        "A05:2021",
    )
    assert (d.file, d.line_start, d.line_end, d.context, d.source_tool, d.rule_id) == (
        None,
        None,
        None,
        [],
        "email",
        "vibescan.email.spf.all_pass",
    )
    assert d.title == "SPF lets any server send mail as shop.dev" and d.snippet == "v=spf1 +all"
    assert d.evidence == {
        "subject": "shop.dev",
        "domain": "shop.dev",
        "record": "spf",
        "name": "shop.dev",
        "source": "nslookup",
        "state": "found",
        "params": {},
        "query": {"rcode": "NOERROR", "ms": 3, "resolver": "127.0.0.1"},
    }
    assert d.remediation.startswith("The SPF record of shop.dev ends in +all")


@pytest.mark.parametrize(
    "source,conf",
    [
        ("pasted", "high"),
        ("declared_absent", "medium"),
        ("header", "medium"),
        ("powershell", "medium"),
        ("live", "high"),
    ],
)
def test_confidence_lowering(source, conf):
    issue = Issue(
        "dmarc.missing",
        "shop.dev",
        "dmarc",
        "_dmarc.shop.dev",
        {},
        "(no record at _dmarc.shop.dev)",
        source=source,
    )
    assert to_draft(issue).confidence == conf
    assert confidence_for(RULES["dkim.none_found"], "header") == "low"


def test_subjects_and_param_cleaning():
    a = Issue(
        "spf.include_unverified",
        "shop.dev",
        "spf",
        "shop.dev",
        {"target": "_spf.a.dev", "value": "not pasted"},
        "",
    )
    b = Issue(
        "spf.include_unverified",
        "shop.dev",
        "spf",
        "shop.dev",
        {"target": "_spf.b.dev", "value": "not pasted"},
        "",
    )
    assert (subject_of(a), subject_of(b)) == ("shop.dev#_spf.a.dev", "shop.dev#_spf.b.dev")
    evil = Issue(
        "spf.syntax",
        "shop.dev",
        "spf",
        "shop.dev",
        {"value": "x\u202ey\x07" + "z" * 300},
        "v=spf1 x",
    )
    title, body = to_draft(evil).title, to_draft(evil).remediation
    assert title == "SPF record of shop.dev has errors"
    assert "\u202e" not in body and "\x07" not in body and "x\ufffdy\ufffd" in body
    assert len(render("{value}", evil.params)) == 120 and render("{nope}", {}) == "?"
    assert to_draft(evil).evidence["params"] == {"value": render("{value}", evil.params)}


# Beyond the brief's vectors: the edges the brief's Interfaces block pins down.


def test_long_subject_is_cut_to_300_with_a_hash_tail():
    target = "t" * 400 + ".dev"
    issue = Issue("spf.include_missing", "shop.dev", "spf", "shop.dev", {"target": target}, "")
    full = "shop.dev#" + target
    subject = subject_of(issue)
    assert len(subject) == 300
    assert subject == full[:283] + "~" + hashlib.sha1(full.encode()).hexdigest()[:16]
    other = Issue(
        "spf.include_missing", "shop.dev", "spf", "shop.dev", {"target": target + "x"}, ""
    )
    assert subject_of(other) != subject and len(subject_of(other)) == 300
    exact = Issue("spf.missing", "d.dev", "spf", "x" * 300, {}, "")
    assert subject_of(exact) == "x" * 300
    assert to_draft(issue).evidence["subject"] == subject


def test_header_issue_subject_is_its_message_name():
    issue = Issue(
        "header.auth_failed",
        "shop.dev",
        "spf",
        "message:shop.dev",
        {"method": "spf", "result": "fail"},
        "Authentication-Results: mx; spf=fail",
        source="header",
    )
    d = to_draft(issue)
    assert d.evidence["subject"] == "message:shop.dev"
    assert d.title == "The pasted message failed spf (fail)"
    assert d.confidence == "low"  # medium lowered one step for a header source


def test_selector_and_snippet():
    issue = Issue(
        "dkim.key_1024",
        "shop.dev",
        "dkim",
        "s1._domainkey.shop.dev",
        {"bits": "1024"},
        "v=DKIM1; p=" + "A" * 600,
        selector="s1",
        source="live",
        state="found",
    )
    d = to_draft(issue)
    assert d.title == "DKIM key s1 of shop.dev is 1024 bits"
    assert d.evidence["selector"] == "s1" and "query" not in d.evidence
    assert d.evidence["subject"] == "s1._domainkey.shop.dev"
    assert len(d.snippet) == 400 and d.cwe == "CWE-326"
    assert d.remediation.startswith("The DKIM key s1._domainkey.shop.dev is 1024 bits")


def test_confidence_steps_and_floor():
    for conf, lowered in (("high", "medium"), ("medium", "low"), ("low", "low")):
        rule = next(r for r in RULES.values() if r.confidence == conf)
        assert confidence_for(rule, "pasted") == conf
        assert confidence_for(rule, "declared_absent") == lowered


def test_unknown_rule_raises():
    with pytest.raises(KeyError):
        to_draft(Issue("spf.nope", "shop.dev", "spf", "shop.dev", {}, ""))


def test_render_leaves_braces_in_values_alone():
    assert render("{value} and {domain}", {"value": "{domain}", "domain": "a.dev"}) == (
        "{domain} and a.dev"
    )
