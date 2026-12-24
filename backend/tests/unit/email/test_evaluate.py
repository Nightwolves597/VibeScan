"""Per-domain evaluation, coverage, finding drafts and the `summary.email` block (M6-B07)."""

from app.email import evaluate
from app.email.evaluate import any_evaluated, coverage_for, drafts_for, email_block, evaluate_domain
from app.email.headers import parse_headers
from app.email.model import Observations, RecordObs
from tests.unit.email.vectors import KEYS


def r(type_, name, *values, state="found", source="pasted", selector=None, query=None):
    return RecordObs(type_, name, state, source, tuple(values), selector=selector, query=query)


def ev(*recs, mode="pasted", **kw):
    return evaluate_domain("shop.dev", Observations(recs), mode=mode, **kw)


def test_a_lone_pasted_spf_is_partial_and_never_says_missing():  # anti-goal (a)
    res = ev(r("spf", "shop.dev", "v=spf1 -all"))
    assert [i.rule for i in res.issues] == [] and res.reason == "records_not_provided"
    assert res.not_checked == ("dmarc", "dkim", "mx", "mta_sts", "tls_rpt", "bimi")
    assert coverage_for([res], dns_problem=False) == (
        {"email_auth": "partial"},
        {"email_auth": "records_not_provided"},
    )


def test_any_evaluated_decides_whether_a_partial_check_is_graded():  # R102
    assert any_evaluated([ev(r("spf", "shop.dev", "v=spf1 -all"))])
    assert any_evaluated([ev(r("dmarc", "_dmarc.shop.dev", state="missing", source="dig"))])
    assert not any_evaluated([ev(headers=parse_headers("From: a@shop.dev"))])
    assert not any_evaluated(
        [ev(r("spf", "shop.dev", "v=spf1 inc", state="truncated", source="powershell"))]
    )


def test_an_unpasted_include_is_unverified_with_a_lower_bound():  # (b)
    res = ev(
        r("spf", "shop.dev", "v=spf1 include:_spf.google.com -all"),
        r("dmarc", "_dmarc.shop.dev", "v=DMARC1; p=reject; rua=mailto:d@shop.dev"),
        r("dkim", "s1._domainkey.shop.dev", "v=DKIM1; p=", selector="s1"),
    )
    assert "spf.include_unverified" in [i.rule for i in res.issues]
    assert res.records[0].facts == {"lookups": 1, "lookups_exact": False, "all": "-all"}
    assert res.reason == "records_not_provided"


def test_servfail_is_lookup_failed_never_missing():  # (c)
    res = ev(
        r("spf", "shop.dev", "v=spf1 -all", source="live"),
        r("dmarc", "_dmarc.shop.dev", state="lookup_failed", source="live"),
        mode="live",
        selectors_tried=21,
    )
    assert "dmarc.missing" not in [i.rule for i in res.issues] and res.reason == "dns_incomplete"
    assert coverage_for([res], dns_problem=False)[1] == {"email_auth": "dns_incomplete"}


def test_declared_absent_dmarc_is_missing_with_medium_confidence():  # (d)
    res = ev(r("dmarc", "_dmarc.shop.dev", state="missing", source="declared_absent"))
    [d] = [
        d for d in drafts_for(res, Observations([])) if d.rule_id == "vibescan.email.dmarc.missing"
    ]
    assert d.confidence == "medium" and d.snippet == "(no record at _dmarc.shop.dev)"


def test_a_full_good_paste_runs_and_the_block_has_the_spec_shape():
    good = [
        r("spf", "shop.dev", "v=spf1 ip4:192.0.2.0/24 -all"),
        r("dmarc", "_dmarc.shop.dev", "v=DMARC1; p=reject; rua=mailto:d@shop.dev"),
        r("dkim", "s1._domainkey.shop.dev", f"v=DKIM1; p={KEYS['rsa2048_spki']}", selector="s1"),
    ]
    res = ev(*good)
    assert res.issues == () and res.reason is None
    assert coverage_for([res], dns_problem=True)[0] == {"email_auth": "partial"}
    block = email_block("pasted", [res], {}, None)
    assert set(block) == {"mode", "domains", "dns"}
    assert block["domains"][0]["records"][0]["type"] == "spf"
    assert set(block["domains"][0]["records"][0]) == {
        "type",
        "name",
        "state",
        "source",
        "selector",
        "note",
        "raw",
        "facts",
        "terms",
        "finding_ids",
    }


def test_finding_ids_land_on_their_record():
    res = ev(r("spf", "shop.dev", "v=spf1 +all"))
    key = res.records[0].issue_keys[0]
    assert key == ("vibescan.email.spf.all_pass", "shop.dev")
    block = email_block("pasted", [res], {key: 41}, None)
    assert block["domains"][0]["records"][0]["finding_ids"] == [41]


def test_a_crashing_check_makes_its_record_unverified(monkeypatch):
    monkeypatch.setattr(evaluate, "dmarc_issues", lambda *a, **k: 1 / 0)
    res = ev(r("dmarc", "_dmarc.shop.dev", "v=DMARC1; p=none"))
    dmarc = next(v for v in res.records if v.type == "dmarc")
    assert dmarc.state == "unverified"
    assert res.errors == ("Could not evaluate the DMARC record of shop.dev (internal error)",)


def test_wildcard_and_header_selector_notes():
    assert (
        ev(mode="live", wildcard=True).selectors_note
        == "This domain answers every name; selectors were not guessed"
    )
    facts = parse_headers(
        "From: a@shop.dev\nDKIM-Signature: v=1; a=rsa-sha256; d=shop.dev; s=s1; b=x"
    )
    res = ev(headers=facts)
    assert (
        res.selectors_note
        == "Selector s1 signed this message — paste s1._domainkey.shop.dev to check its key"
    )
    assert res.message == {"from": "shop.dev", "results": []}


def test_live_query_facts_reach_the_evidence():
    q = {"rcode": "NOERROR", "ms": 4, "resolver": "127.0.0.1"}
    res = ev(r("spf", "shop.dev", "v=spf1 +all", source="live", query=q), mode="live")
    obs = Observations([r("spf", "shop.dev", "v=spf1 +all", source="live", query=q)])
    assert drafts_for(res, obs)[0].evidence["query"] == q


GOOD = (
    r("spf", "shop.dev", "v=spf1 ip4:192.0.2.0/24 -all"),
    r("dmarc", "_dmarc.shop.dev", "v=DMARC1; p=reject; rua=mailto:d@shop.dev"),
    r("dkim", "s1._domainkey.shop.dev", f"v=DKIM1; p={KEYS['rsa2048_spki']}", selector="s1"),
)


def test_records_come_in_spec_order_with_their_terms():
    res = ev(
        r("bimi", "default._bimi.shop.dev", "v=BIMI1; l=https://shop.dev/logo.svg"),
        r("tls_rpt", "_smtp._tls.shop.dev", "v=TLSRPTv1; rua=mailto:t@shop.dev"),
        r(
            "mta_sts_policy",
            "mta-sts.shop.dev",
            "version: STSv1\nmode: testing\nmx: mx.shop.dev\nmax_age: 86400",
        ),
        r("mta_sts", "_mta-sts.shop.dev", "v=STSv1; id=20261105"),
        r("mx", "shop.dev", "0 ."),
        *GOOD,
    )
    assert [v.type for v in res.records] == [
        "spf",
        "dmarc",
        "dkim",
        "mx",
        "mta_sts",
        "mta_sts_policy",
        "tls_rpt",
        "bimi",
    ]
    assert res.not_checked == ()
    mx = res.records[3]
    assert mx.terms[0].rule == "mx.null" and mx.terms[0].meaning.startswith("Null MX")
    policy = res.records[5]
    assert [t.rule for t in policy.terms] == [None, "mta_sts.testing", None, None]
    assert res.records[2].facts == {"key_type": "rsa", "bits": 2048}
    assert res.records[1].facts == {"policy": "reject", "pct": 100, "inherited_from": None}


def test_a_sub_domain_without_its_parent_is_unverified_not_missing():  # Plan decision 12
    res = evaluate_domain(
        "mail.shop.dev",
        Observations([r("dmarc", "_dmarc.mail.shop.dev", state="missing", source="dig")]),
        mode="pasted",
    )
    assert [i.rule for i in res.issues] == [] and res.records[0].state == "unverified"
    assert res.reason == "records_not_provided" and res.org_domain == "shop.dev"


def test_a_sub_domain_inherits_its_parents_policy():
    res = evaluate_domain(
        "mail.shop.dev",
        Observations(
            [
                r("dmarc", "_dmarc.mail.shop.dev", state="missing", source="dig"),
                r("dmarc", "_dmarc.shop.dev", "v=DMARC1; p=reject; sp=quarantine"),
            ]
        ),
        mode="pasted",
    )
    view = res.records[0]
    assert [i.rule for i in res.issues] == ["dmarc.inherited"]
    assert view.state == "missing" and view.raw == "v=DMARC1; p=reject; sp=quarantine"
    assert view.facts["inherited_from"] == "shop.dev" and view.facts["policy"] == "quarantine"
    assert view.issue_keys == (("vibescan.email.dmarc.inherited", "_dmarc.mail.shop.dev#shop.dev"),)


def test_a_crash_outside_the_core_records_still_makes_coverage_partial(monkeypatch):
    monkeypatch.setattr(evaluate, "mx_issues", lambda *a, **k: [][0])
    res = ev(*GOOD, r("mx", "shop.dev", "10 mx.shop.dev"))
    assert res.records[3].state == "unverified" and res.records[3].terms == ()
    assert res.errors == ("Could not evaluate the MX record of shop.dev (internal error)",)
    assert res.reason == "records_not_provided"
    assert [v.state for v in res.records[:3]] == ["found", "found", "found"]


def test_live_dkim_none_found_gets_one_view_not_one_per_selector():
    misses = [
        r("dkim", f"s{i}._domainkey.shop.dev", state="missing", source="live", selector=f"s{i}")
        for i in range(8)
    ]
    res = ev(*misses, mode="live", selectors_tried=8)
    [view] = [v for v in res.records if v.type == "dkim"]
    assert view.state == "missing" and view.issue_keys[0][0] == "vibescan.email.dkim.none_found"
    assert res.reason is None and "dkim" not in res.not_checked


def test_drafts_are_unique_per_rule_and_subject():
    res = ev(r("spf", "shop.dev", "v=spf1 +all"))
    doubled = evaluate.DomainResult(**{**res.__dict__, "issues": res.issues * 2})
    assert len(drafts_for(doubled, Observations([]))) == len(res.issues)


def test_the_block_is_capped_and_cleaned():
    long_spf = "v=spf1 " + "ip4:192.0.2.1 " * 300 + "-all\x1b"
    res = ev(
        r("spf", "shop.dev", long_spf),
        *[r("bimi", f"b{i}._bimi.shop.dev", "v=BIMI1") for i in range(40)],
    )
    block = email_block("pasted", [res] * 7, {}, {"resolvers": ["127.0.0.1"]})
    assert len(block["domains"]) == 5 and block["dns"] == {"resolvers": ["127.0.0.1"]}
    records = block["domains"][0]["records"]
    assert len(records) == 30 and len(records[0]["raw"]) == 2048
    assert len(records[0]["terms"]) == 40 and "\x1b" not in records[0]["raw"]


def test_live_dkim_lookups_that_all_failed_raise_no_finding():  # I1
    failed = [
        r(
            "dkim",
            f"s{i}._domainkey.shop.dev",
            state="lookup_failed",
            source="live",
            selector=f"s{i}",
        )
        for i in range(4)
    ]
    res = ev(*failed, mode="live", selectors_tried=4)
    assert not [i for i in res.issues if i.record == "dkim"]
    assert [v.state for v in res.records if v.type == "dkim"] == ["lookup_failed"] * 4
    assert res.reason == "dns_incomplete"


def test_live_dkim_one_missing_and_one_timed_out_raises_no_finding():  # I1
    recs = [
        r("dkim", "s1._domainkey.shop.dev", state="missing", source="live", selector="s1"),
        r("dkim", "s2._domainkey.shop.dev", state="lookup_failed", source="live", selector="s2"),
    ]
    res = ev(*recs, mode="live", selectors_tried=2)
    assert not [i for i in res.issues if i.record == "dkim"]
    assert "missing" not in [v.state for v in res.records if v.type == "dkim"]
    assert res.reason == "dns_incomplete"
