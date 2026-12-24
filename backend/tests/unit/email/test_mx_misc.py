"""MX, MTA-STS, TLS-RPT and BIMI checks: spec §5.5-§5.6 vectors M1-M6."""

from app.email.bimi import bimi_issues
from app.email.model import Observations, RecordObs
from app.email.mtasts import mta_sts_issues, parse_sts_policy, parse_sts_txt
from app.email.mx import MxEntry, mx_issues, parse_mx
from app.email.tlsrpt import tls_rpt_issues


def obs(*recs):
    return Observations(recs)


def r(type_, name, *values, state="found", source="pasted"):
    return RecordObs(type_, name, state, source, tuple(values))


def test_null_mx():  # M1, M2
    null = r("mx", "shop.dev", "0 .")
    assert [
        i.rule for i in mx_issues("shop.dev", obs(null, r("spf", "shop.dev", "v=spf1 -all")))
    ] == ["mx.null"]
    got = mx_issues("shop.dev", obs(null, r("spf", "shop.dev", "v=spf1 include:x.dev -all")))
    assert [(i.rule, i.params.get("value")) for i in got] == [
        ("mx.null", None),
        ("mx.null_spf_open", "v=spf1 include:x.dev -all"),
    ]
    assert [
        i.rule
        for i in mx_issues("shop.dev", obs(r("mx", "shop.dev", state="missing", source="live")))
    ] == ["mx.missing"]
    assert mx_issues("shop.dev", obs(r("mx", "shop.dev", state="missing", source="dig"))) == []
    assert (
        parse_mx("10 MX1.Shop.Dev.") == MxEntry(10, "mx1.shop.dev")
        and parse_mx("70000 x.dev") is None
    )


def test_mta_sts():  # M3, M4
    assert [
        i.rule
        for i in mta_sts_issues(
            "shop.dev", obs(r("mta_sts", "_mta-sts.shop.dev", "v=STSv1;")), has_mx=True
        )
    ] == ["mta_sts.malformed"]
    policy = "version: STSv1\nmode: testing\nmx: mx.shop.dev\nmax_age: 86400"
    assert [
        i.rule
        for i in mta_sts_issues(
            "shop.dev", obs(r("mta_sts_policy", "mta-sts.shop.dev", policy)), has_mx=True
        )
    ] == ["mta_sts.testing"]
    assert [
        i.rule
        for i in mta_sts_issues(
            "shop.dev",
            obs(r("mta_sts_policy", "mta-sts.shop.dev", policy.replace("testing", "none"))),
            has_mx=True,
        )
    ] == ["mta_sts.disabled"]
    assert parse_sts_policy(
        "version: STSv1\nmode: enforce\nmax_age: 99999999"
    ).errors  # no mx, max_age too big
    missing = r("mta_sts", "_mta-sts.shop.dev", state="missing", source="live")
    assert [i.rule for i in mta_sts_issues("shop.dev", obs(missing), has_mx=True)] == [
        "mta_sts.missing"
    ]
    assert mta_sts_issues("shop.dev", obs(missing), has_mx=None) == []
    assert parse_sts_txt("v=STSv1; id=20261104").errors == ()


def test_tls_rpt_and_bimi():  # M5, M6
    assert [
        i.rule
        for i in tls_rpt_issues(
            "shop.dev",
            obs(r("tls_rpt", "_smtp._tls.shop.dev", "v=TLSRPTv1; rua=ftp://x")),
            has_mta_sts=True,
        )
    ] == ["tls_rpt.malformed"]
    gone = r("tls_rpt", "_smtp._tls.shop.dev", state="missing", source="live")
    assert [i.rule for i in tls_rpt_issues("shop.dev", obs(gone), has_mta_sts=True)] == [
        "tls_rpt.missing"
    ]
    bimi = r("bimi", "default._bimi.shop.dev", "v=BIMI1; l=https://shop.dev/logo.svg")
    assert [i.rule for i in bimi_issues("shop.dev", obs(bimi), dmarc_enforced=False)] == [
        "bimi.without_enforcement"
    ]
    assert bimi_issues("shop.dev", obs(bimi), dmarc_enforced=True) == []
    assert bimi_issues("shop.dev", obs(bimi), dmarc_enforced=None) == []
    assert [
        i.rule
        for i in bimi_issues(
            "shop.dev",
            obs(r("bimi", "default._bimi.shop.dev", "v=BIMI1; l=http://x")),
            dmarc_enforced=None,
        )
    ] == ["bimi.malformed"]
