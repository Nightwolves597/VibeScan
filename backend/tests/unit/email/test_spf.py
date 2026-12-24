"""SPF parser and evaluator: spec §5.2 vectors S1-S17 plus the loop and cap cases."""

import pytest

from app.email.model import Observations, RecordObs
from app.email.spf import is_spf, lookup_text, parse_spf, spf_issues, spf_walk
from tests.unit.email.vectors import GOOGLE, NET


def spf(name, *values, state="found", source="pasted", note=None):
    return RecordObs("spf", name, state, source, tuple(values), note=note)


def run(domain, *recs, live=False):
    obs = Observations(recs)
    return sorted(i.rule for i in spf_issues(domain, obs, live=live)), spf_walk(domain, obs)


ELEVEN = "v=spf1 " + " ".join(f"include:i{i}.mail.dev" for i in range(11)) + " -all"


@pytest.mark.parametrize(
    "value,extra,rules,lookups",
    [
        ("v=spf1 +all", [], ["spf.all_pass"], "0"),  # S1
        ("v=spf1 include:_spf.google.com ~all", [GOOGLE, *NET], ["spf.all_softfail"], "4"),  # S2
        ("v=spf1 include:_spf.google.com -all", [], ["spf.include_unverified"], "at least 1"),  # S3
        ("v=spf1 a mx ptr -all", [], ["spf.ptr"], "3"),  # S4
        (
            ELEVEN,
            [spf(f"i{i}.mail.dev", "v=spf1 -all") for i in range(11)],
            ["spf.too_many_lookups"],
            "11",
        ),  # S5
        (
            "v=spf1 " + " ".join(f"a:h{i}.mail.dev" for i in range(9)) + " -all",
            [],
            ["spf.lookups_near_limit"],
            "9",
        ),  # S6
        ("v=spf1 ip4:10.0.0.0/8 -all", [], ["spf.wide_network"], "0"),  # S7
        ("v=spf1 ip6:2001:db8::/16 -all", [], ["spf.wide_network"], "0"),  # S8
        ("v=spf1 ip4:198.51.0.0/16 -all", [], [], "0"),
        (
            "v=spf1 include:a.test -all",
            [spf("a.test", "v=spf1 include:shop.dev -all")],
            ["spf.include_loop"],
            "2",
        ),  # S10
        ("v=spf1 ip4:203.0.113.5 foo:bar -all", [], ["spf.syntax"], "0"),  # S11
        ("v=spf1 mx", [], ["spf.no_all"], "1"),  # S12
        ("v=spf1 -all redirect=_spf.example.net", [], ["spf.redirect_ignored"], "0"),  # S13
        ("V=SPF1 IP4:192.0.2.1 -ALL", [], [], "0"),  # S14
        ("v=spf1 exists:%{i}._spf.shop.dev -all", [], ["spf.macros"], "1"),  # S17
        ("v=spf1 ?all", [], ["spf.all_neutral"], "0"),
        ("v=spf1 -all ip4:192.0.2.1", [], ["spf.after_all"], "0"),
        ("v=spf1 ip4:203.0.113.7/24 -all", [], [], "0"),  # host bits: note only
    ],
)
def test_vectors(value, extra, rules, lookups):
    got, walk = run("shop.dev", spf("shop.dev", value), *extra)
    assert got == rules and lookup_text(walk) == lookups


def test_multiple_states_and_non_spf_text():
    assert run("shop.dev", spf("shop.dev", "v=spf1 -all", "v=spf1 +all"))[0] == [
        "spf.multiple"
    ]  # S9
    assert run("shop.dev", spf("shop.dev", state="missing", source="dig"))[0] == ["spf.missing"]
    assert run("shop.dev", spf("shop.dev", state="not_provided"))[0] == []
    assert (
        run("shop.dev", spf("shop.dev", "v=spf1 inc", state="truncated", source="powershell"))[0]
        == []
    )
    assert not is_spf("v=spf10 -all") and is_spf("v=spf1") and is_spf("V=SPF1 -all")  # S15


def test_too_long():  # S16
    value = "v=spf1 " + " ".join(["ip4:192.0.2.1"] * 45) + " -all"
    issues = spf_issues("shop.dev", Observations([spf("shop.dev", value)]), live=False)
    assert [(i.rule, i.params["count"]) for i in issues] == [("spf.too_long", str(len(value)))]


def test_include_missing_and_void_lookups_live():
    targets = [spf(f"gone{i}.mail.dev", state="missing", source="live") for i in range(3)]
    value = "v=spf1 " + " ".join(f"include:gone{i}.mail.dev" for i in range(3)) + " -all"
    got, walk = run("shop.dev", spf("shop.dev", value, source="live"), *targets, live=True)
    assert got == ["spf.include_missing"] * 3 + ["spf.void_lookups"]
    assert walk.void == ("gone0.mail.dev", "gone1.mail.dev", "gone2.mail.dev")


def test_redirect_loop_is_a_loop_not_a_hang():
    got, walk = run(
        "shop.dev",
        spf("shop.dev", "v=spf1 redirect=_spf.shop.dev"),
        spf("_spf.shop.dev", "v=spf1 redirect=shop.dev"),
    )
    assert got == ["spf.include_loop"] and walk.loops == ("shop.dev",) and walk.permerror


def test_a_chain_deeper_than_the_caps_stops_at_eleven_lookups():
    chain = [spf(f"c{i}.mail.dev", f"v=spf1 include:c{i + 1}.mail.dev -all") for i in range(12)]
    got, walk = run("shop.dev", spf("shop.dev", "v=spf1 include:c0.mail.dev -all"), *chain)
    assert got == ["spf.too_many_lookups"] and (walk.lookups, walk.exact) == (11, False)


def test_terms_notes_and_params():
    rec = parse_spf("v=spf1 ip4:10.0.0.0/8 ip4:203.0.113.7/24 include:%{d}.x.dev ~all")
    assert [t.kind for t in rec.terms] == ["ip4", "ip4", "include", "all"]
    assert rec.terms[1].note == "host bits set" and rec.macros == ("include:%{d}.x.dev",)
    issue = next(
        i
        for i in spf_issues("shop.dev", Observations([spf("shop.dev", rec.raw)]), live=False)
        if i.rule == "spf.wide_network"
    )
    assert issue.params["value"] == "ip4:10.0.0.0/8" and issue.terms == ("ip4:10.0.0.0/8",)


def test_a_redirect_supplies_the_effective_all():
    got, walk = run(
        "shop.dev",
        spf("shop.dev", "v=spf1 redirect=_spf.shop.dev"),
        spf("_spf.shop.dev", "v=spf1 ip4:192.0.2.0/24 ~all"),
    )
    assert got == ["spf.all_softfail"] and walk.effective_all == "~" and lookup_text(walk) == "1"


def test_an_unchecked_redirect_is_unverified_never_no_all():
    got, walk = run("shop.dev", spf("shop.dev", "v=spf1 redirect=_spf.vendor.dev"))
    assert got == ["spf.include_unverified"] and lookup_text(walk) == "at least 1"


def test_unavailable_targets_carry_their_note():
    target = spf("_spf.vendor.dev", state="lookup_failed", source="live", note="timed out")
    issues = spf_issues(
        "shop.dev",
        Observations([spf("shop.dev", "v=spf1 include:_spf.vendor.dev -all"), target]),
        live=True,
    )
    assert [(i.rule, dict(i.params)) for i in issues] == [
        ("spf.include_unverified", {"target": "_spf.vendor.dev", "value": "timed out"})
    ]
    assert issues[0].terms == ("include:_spf.vendor.dev",)


@pytest.mark.parametrize(
    "value",
    [
        "v=spf1 ip6:fe80::1%eth0 -all",
        "v=spf1 ip4:1.2.3.4/99 a:/24 mx//999 include: exp= -all",
        "v=spf1 " + "a " * 70 + "-all",
        "v=spf1 \x00\u202e redirect=x.dev redirect=y.dev",
    ],
)
def test_odd_records_never_raise(value):
    rec = parse_spf(value)
    assert rec.errors and len(rec.terms) <= 64
    spf_issues("shop.dev", Observations([spf("shop.dev", value)]), live=False)


@pytest.mark.parametrize(
    "value",
    [
        "v=spf1 -ip4:0.0.0.0/0 include:_spf.google.com ~all",
        "v=spf1 ~ip4:10.0.0.0/8 -all",
        "v=spf1 ?ip6:2001:db8::/16 -all",
    ],
)
def test_a_wide_range_that_does_not_pass_is_not_wide_network(value):  # I3
    got, _ = run("shop.dev", spf("shop.dev", value), GOOGLE, *NET)
    assert "spf.wide_network" not in got


def test_an_explicit_pass_on_a_wide_range_is_wide_network():
    got, _ = run("shop.dev", spf("shop.dev", "v=spf1 +ip4:10.0.0.0/8 -all"))
    assert got == ["spf.wide_network"]


def test_a_lopsided_tree_cut_by_the_live_prefetch_still_fails_the_limit():  # Minor 7
    # The live prefetch walks breadth-first: deep.dev, wide.dev (1, 2), d1.dev and w0..w8
    # (3..12, so w7 and w8 are past 10 and not looked up), then d2.dev (13, not looked up).
    # The evaluator walks depth-first and meets d2.dev at lookup 3: the count is then a lower
    # bound, but the record still fails the limit.
    limit = "not looked up: limit reached"
    recs = [
        spf("shop.dev", "v=spf1 include:deep.dev include:wide.dev -all"),
        spf("deep.dev", "v=spf1 include:d1.dev -all", source="live"),
        spf("d1.dev", "v=spf1 include:d2.dev -all", source="live"),
        spf("d2.dev", state="lookup_failed", source="live", note=limit),
        spf(
            "wide.dev",
            "v=spf1 " + " ".join(f"include:w{i}.dev" for i in range(9)) + " -all",
            source="live",
        ),
        *(spf(f"w{i}.dev", "v=spf1 -all", source="live") for i in range(7)),
        *(spf(f"w{i}.dev", state="lookup_failed", source="live", note=limit) for i in (7, 8)),
    ]
    got, walk = run("shop.dev", *recs, live=True)
    assert "spf.too_many_lookups" in got and "spf.lookups_near_limit" not in got
    assert (walk.lookups, walk.exact) == (11, False) and lookup_text(walk) == "at least 11"
