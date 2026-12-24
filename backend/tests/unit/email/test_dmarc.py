"""DMARC parser and evaluator: spec §5.3 vectors D1-D12 plus inheritance and rua authorisation."""

import pytest

from app.email.dmarc import DmarcPolicy, dmarc_issues, parse_dmarc, rua_domains
from app.email.model import Observations, RecordObs


def dm(name, *values, state="found", source="pasted"):
    return RecordObs("dmarc", name, state, source, tuple(values))


def rules(domain, *recs, live=False):
    issues, _ = dmarc_issues(domain, Observations(recs), live=live)
    return sorted(i.rule for i in issues)


D = "_dmarc.shop.dev"


@pytest.mark.parametrize(
    "values,expected",
    [
        ((), ["dmarc.missing"]),  # D1 (dig NXDOMAIN)
        (("v=DMARC1; p=none; rua=mailto:d@shop.dev",), ["dmarc.p_none"]),  # D2
        (("v=DMARC1; p=reject",), ["dmarc.no_rua"]),  # D3
        (("p=reject; v=DMARC1",), ["dmarc.malformed"]),  # D4
        (("v=DMARC1; p=reject; p=none",), ["dmarc.malformed"]),  # D5
        (
            ("v=DMARC1; p=quarantine; pct=25; rua=mailto:d@shop.dev",),
            ["dmarc.p_quarantine", "dmarc.pct_partial"],
        ),  # D6
        (("v=DMARC1; p=reject; sp=none; rua=mailto:d@shop.dev",), ["dmarc.sp_none"]),  # D7
        (
            ("v=DMARC1; p=reject; adkim=x; rua=mailto:d@shop.dev",),
            ["dmarc.alignment_invalid"],
        ),  # D8
        (("v=DMARC1; p=reject", "v=DMARC1; p=none"), ["dmarc.multiple"]),  # D9
        (("v=DMARC1; p=reject; rua=https://x",), ["dmarc.malformed"]),  # D11
        (("v=dmarc1; p=reject; rua=mailto:d@shop.dev",), []),
        ((" v = DMARC1 ;p=reject ; rua=mailto:d@shop.dev ;",), []),
    ],
)
def test_vectors(values, expected):
    rec = dm(
        D, *values, state="found" if values else "missing", source="pasted" if values else "dig"
    )
    assert rules("shop.dev", rec) == expected


def test_external_reports_need_authorisation_live():  # D10
    rec = dm(D, "v=DMARC1; p=reject; rua=mailto:x@vendor.dev,mailto:me@shop.dev", source="live")
    auth = dm("shop.dev._report._dmarc.vendor.dev", state="missing", source="live")
    assert rules("shop.dev", rec, auth, live=True) == ["dmarc.rua_unauthorised"]
    assert rules("shop.dev", rec, live=True) == [] and rules("shop.dev", rec, auth) == []


def test_subdomain_inherits_the_parent_policy():  # D12
    sub, parent = (
        dm("_dmarc.mail.shop.dev", state="missing", source="dig"),
        dm(D, "v=DMARC1; p=reject"),
    )
    issues, policy = dmarc_issues("mail.shop.dev", Observations([sub, parent]), live=False)
    assert [(i.rule, i.params["target"], i.params["policy"]) for i in issues] == [
        ("dmarc.inherited", "shop.dev", "p=reject")
    ]
    assert policy == DmarcPolicy("reject", None, 100, "shop.dev") and policy.enforced
    assert dmarc_issues("mail.shop.dev", Observations([sub]), live=False) == ([], None)
    assert rules("mail.shop.dev", sub, dm(D, state="missing", source="dig")) == ["dmarc.missing"]


def test_an_idn_rua_domain_is_judged_by_its_a_label():  # Minor 4
    rec = dm(D, "v=DMARC1; p=reject; rua=mailto:x@Bücher.dev", source="live")
    auth = dm("shop.dev._report._dmarc.xn--bcher-kva.dev", state="missing", source="live")
    issues, _ = dmarc_issues("shop.dev", Observations((rec, auth)), live=True)
    assert [(i.rule, i.params["target"]) for i in issues] == [
        ("dmarc.rua_unauthorised", "xn--bcher-kva.dev")
    ]
    assert rua_domains(parse_dmarc("v=DMARC1; p=reject; rua=mailto:x@Bücher.dev")) == [
        "xn--bcher-kva.dev"
    ]
    assert rua_domains(
        parse_dmarc("v=DMARC1; rua=mailto:a@xn--bcher-kva.dev,mailto:b@bücher.dev")
    ) == ["xn--bcher-kva.dev"]
    bad = "v=DMARC1; p=reject; rua=mailto:x@a..b"  # not encodable: kept as written
    assert rua_domains(parse_dmarc(bad)) == ["a..b"]
