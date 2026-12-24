"""Pasted input reader: dig, Windows nslookup, Resolve-DnsName, zone, bare values, headers."""

from pathlib import Path

from app.email.dmarc import dmarc_issues
from app.email.headers import header_selectors
from app.email.model import Observations
from app.email.paste import decode_txt, found_types, parse_paste
from app.email.spf import spf_issues

PASTE = Path(__file__).parents[2] / "fixtures" / "email" / "paste"


def rows(result):
    return [(r.type, r.name, r.state, r.source, r.values, r.selector) for r in result.records]


def load(name, domains=("shop.dev",), **kw):
    return parse_paste((PASTE / name).read_bytes().decode("utf-8"), list(domains), **kw)


def test_dig_answer():
    assert rows(load("dig_answer.txt")) == [
        ("spf", "shop.dev", "found", "dig", ("v=spf1 include:_spf.google.com ~all",), None),
        (
            "dmarc",
            "_dmarc.shop.dev",
            "found",
            "dig",
            ("v=DMARC1; p=reject; rua=mailto:d@shop.dev",),
            None,
        ),
        ("spf", "_spf.google.com", "found", "dig", ("v=spf1 ip4:35.190.247.0/24 ~all",), None),
        ("mx", "shop.dev", "found", "dig", ("10 mx1.shop.dev",), None),
    ]


def test_dmarc_split_across_strings_joins_without_separator():
    for name in ("dig_answer.txt", "nslookup_windows.txt"):
        res = load(name)
        [dmarc] = [r for r in res.records if r.type == "dmarc"]
        assert dmarc.values == ("v=DMARC1; p=reject; rua=mailto:d@shop.dev",)
        issues, _ = dmarc_issues("shop.dev", Observations(res.records), live=False)
        assert "dmarc.malformed" not in {i.rule for i in issues}


def test_dig_negative_answers_are_evidence():
    assert [(t, n, s, src) for t, n, s, src, _, _ in rows(load("dig_negative.txt"))] == [
        ("dmarc", "_dmarc.shop.dev", "missing", "dig"),
        ("dkim", "s1._domainkey.shop.dev", "missing", "dig"),
        ("mx", "shop.dev", "lookup_failed", "dig"),
    ]


def test_windows_nslookup_crlf():
    assert b"\r\n" in (PASTE / "nslookup_windows.txt").read_bytes()
    got = rows(load("nslookup_windows.txt"))
    assert got[0] == (
        "spf",
        "shop.dev",
        "found",
        "nslookup",
        ("v=spf1 include:_spf.google.com ~all",),
        None,
    )
    assert got[2] == (
        "dkim",
        "google._domainkey.shop.dev",
        "found",
        "nslookup",
        ("v=DKIM1; k=rsa; p=MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8A",),
        "google",
    )
    assert [(t, s) for t, _, s, *_ in rows(load("nslookup_nxdomain.txt"))] == [
        ("dmarc", "missing"),
        ("mx", "missing"),
    ]


def test_powershell_cut_off_rows():
    res = load("resolve_dnsname_table.txt")
    dkim = next(r for r in res.records if r.type == "dkim")
    assert (dkim.state, dkim.source, dkim.note, dkim.selector) == (
        "truncated",
        "powershell",
        "cut off by PowerShell",
        "s1",
    )
    assert (
        "Run Resolve-DnsName s1._domainkey.shop.dev -Type TXT | Select-Object -ExpandProperty Strings"
        in res.warnings
    )


def test_zone_bare_values_and_escapes():
    assert rows(load("zone_multiline.txt"))[0][4] == ("v=DKIM1; k=rsa; p=AAAABBBB",)
    assert rows(load("bare_values.txt")) == [
        ("spf", "shop.dev", "found", "pasted", ("v=spf1 include:mailgun.org ~all",), None),
        ("dmarc", "_dmarc.shop.dev", "found", "pasted", ("v=DMARC1; p=none",), None),
        (
            "dkim",
            "(unnamed selector)",
            "found",
            "pasted",
            ("v=DKIM1; k=rsa; p=MIGfMA0GCSqG SIb3DQEBAQUAA4GN",),
            None,
        ),
    ]
    assert len(load("bare_values.txt", ("shop.dev", "other.dev")).unattributed) == 3
    assert decode_txt(r'"a\"b\\c\059" "d"') == 'a"b\\c;d'
    owner = parse_paste('selector1._domainkey.shop.dev "v=DKIM1; p="', ["shop.dev"])
    assert rows(owner)[0][5] == "selector1"


def test_headers_and_selectors():
    res = load("headers_gmail.txt")
    assert res.records == () and res.headers.from_domain == "shop.dev"
    assert header_selectors(res.headers, "shop.dev") == ["s1"]


def test_attribution_and_include_chains():
    text = (
        'shop.dev. IN TXT "v=spf1 include:_spf.vendor.dev -all"\n'
        '_spf.vendor.dev. IN TXT "v=spf1 include:_s2.vendor.dev -all"\n'
        '_s2.vendor.dev. IN TXT "v=spf1 ip4:192.0.2.0/24 -all"\n'
        'x.vendor.dev. IN TXT "v=spf1 -all"\n'
    )
    res = parse_paste(text, ["shop.dev"])
    assert [r.name for r in res.records] == ["shop.dev", "_spf.vendor.dev", "_s2.vendor.dev"]
    assert res.unattributed == ("x.vendor.dev",)
    mixed = load("mixed_two_domains.txt", ("shop.dev", "other.dev"))
    assert [r.name for r in mixed.records] == [
        "shop.dev",
        "_dmarc.other.dev",
    ] and mixed.unattributed == ("unrelated.dev",)


def test_declared_absent_and_garbage_and_caps():
    res = parse_paste("v=spf1 -all", ["shop.dev"], declared_absent={"shop.dev": ["dmarc", "spf"]})
    assert rows(res)[1][:4] == ("dmarc", "_dmarc.shop.dev", "missing", "declared_absent")
    assert "You said there is no SPF record for shop.dev, but one was pasted" in res.warnings
    junk = load("garbage.txt")
    assert junk.records == () and junk.unrecognised_lines == 6
    lines = "\n".join(f's{i}._domainkey.shop.dev. IN TXT "v=DKIM1; p="' for i in range(501))
    big = parse_paste(lines, ["shop.dev"])
    assert len(big.records) == 50 and "Only the first 500 lines were read" in big.warnings
    assert "Only the first 50 records were used" in big.warnings
    long = parse_paste("v=spf1 " + "ip4:192.0.2.1 " * 400 + "-all", ["shop.dev"])
    assert (long.records[0].state, long.records[0].note) == (
        "truncated",
        "longer than 4096 characters",
    )


def test_bom_crlf_and_nul_are_normalised():
    raw = (PASTE / "dig_answer.txt").read_text("utf-8")
    assert rows(
        parse_paste("\ufeff" + raw.replace("\n", "\r\n").replace("~all", "~a\x00ll"), ["shop.dev"])
    ) == rows(load("dig_answer.txt"))


def test_policy_file_nslookup_addresses_and_found_types():
    text = (
        "version: STSv1\nmode: enforce\nmx: mail.shop.dev\nmax_age: 86400\n\n"
        "Non-authoritative answer:\nName:    www.shop.dev\nAddresses:  2001:db8::1\n          192.0.2.1\nName:    shop.dev\nAddress:  192.0.2.1\n\n"
        "shop.dev. 300 IN MX 0 .\n"
    )
    res = parse_paste(text, ["shop.dev"])
    assert [(r.type, r.name, r.values) for r in res.records] == [
        (
            "mta_sts_policy",
            "mta-sts.shop.dev",
            ("version: STSv1\nmode: enforce\nmx: mail.shop.dev\nmax_age: 86400",),
        ),
        ("mx", "shop.dev", ("0 .",)),
    ]
    assert res.warnings == ("Run nslookup -type=txt www.shop.dev",) and res.unrecognised_lines == 0
    assert found_types(res, "shop.dev") == {"mta_sts_policy", "mx"}
    assert found_types(load("bare_values.txt"), "shop.dev") == {"spf", "dmarc", "dkim"}


def test_cname_target_is_read_as_the_scan_domain_name():
    text = (
        "s1._domainkey.shop.dev. 300 IN CNAME s1.domainkey.u1.wl.sendgrid.net.\n"
        's1.domainkey.u1.wl.sendgrid.net. 300 IN TXT "k=rsa; p=MIGf"\n'
    )
    res = parse_paste(text, ["shop.dev"])
    assert rows(res) == [
        ("dkim", "s1._domainkey.shop.dev", "found", "pasted", ("k=rsa; p=MIGf",), "s1")
    ]
    assert res.unattributed == ()
    windows = (
        "s1._domainkey.shop.dev  canonical name = s1.domainkey.u1.wl.sendgrid.net\n"
        's1.domainkey.u1.wl.sendgrid.net  text =\n\n        "k=rsa; p=MIGf"\n'
    )
    assert rows(parse_paste(windows, ["shop.dev"])) == [
        ("dkim", "s1._domainkey.shop.dev", "found", "nslookup", ("k=rsa; p=MIGf",), "s1")
    ]


def _text(name):
    return (PASTE / name).read_bytes().decode("utf-8")


def _rules(res):
    obs = Observations(res.records)
    dmarc, _ = dmarc_issues("shop.dev", obs, live=False)
    return {i.rule for i in dmarc} | {i.rule for i in spf_issues("shop.dev", obs, live=False)}


def test_repeated_rr_is_one_record():
    """An RRset is a set (RFC 2181 section 5): the same RR pasted twice is still one record."""
    for second in ("dig_answer.txt", "nslookup_windows.txt"):
        res = parse_paste(_text("dig_answer.txt") + "\n" + _text(second), ["shop.dev"])
        [spf] = [r for r in res.records if r.type == "spf" and r.name == "shop.dev"]
        [dmarc] = [r for r in res.records if r.type == "dmarc"]
        assert spf.values == ("v=spf1 include:_spf.google.com ~all",)
        assert dmarc.values == ("v=DMARC1; p=reject; rua=mailto:d@shop.dev",)
        assert not {"dmarc.multiple", "spf.multiple"} & _rules(res)


def test_two_distinct_spf_rrs_are_still_multiple():
    text = (
        'shop.dev. 300 IN TXT "v=spf1 include:_spf.google.com ~all"\n'
        'shop.dev. 300 IN TXT "v=spf1 -all"\n'
        'shop.dev. 300 IN TXT "v=spf1 include:_spf.google.com ~all"\n'
    )
    res = parse_paste(text, ["shop.dev"])
    [spf] = [r for r in res.records if r.type == "spf"]
    assert spf.values == ("v=spf1 include:_spf.google.com ~all", "v=spf1 -all")
    assert "spf.multiple" in _rules(res)


NO_ANSWER = (
    "Server:  router.lan\nAddress:  192.168.1.1\n\n*** router.lan can't find shop.dev: No answer\n"
)


def test_a_type_less_no_answer_at_the_apex_is_no_spf_evidence():  # Minor 3
    for command in ("", "C:\\Users\\me>nslookup -type=mx shop.dev\n", "> set type=a\n"):
        res = parse_paste(command + NO_ANSWER, ["shop.dev"])
        assert not [r for r in res.records if r.type == "spf"], command
        assert spf_issues("shop.dev", Observations(res.records), live=False) == []
    mx = parse_paste("C:\\Users\\me>nslookup -type=mx shop.dev\n" + NO_ANSWER, ["shop.dev"])
    assert [(r.type, r.state) for r in mx.records] == [("mx", "missing")]


def test_a_no_answer_to_a_txt_query_at_the_apex_is_spf_missing():
    for command in (
        "C:\\Users\\me>nslookup -type=txt shop.dev\n",
        "PS C:\\Users\\me> nslookup -q=TXT shop.dev\n",
        "> set querytype=txt\n",
    ):
        res = parse_paste(command + NO_ANSWER, ["shop.dev"])
        assert [(r.type, r.name, r.state) for r in res.records] == [
            ("spf", "shop.dev", "missing")
        ], command
        rules = [i.rule for i in spf_issues("shop.dev", Observations(res.records), live=False)]
        assert rules == ["spf.missing"]


def test_nxdomain_at_the_apex_is_still_evidence_of_absence():
    text = "*** router.lan can't find shop.dev: Non-existent domain\n"
    res = parse_paste(text, ["shop.dev"])
    assert ("spf", "shop.dev", "missing") in [(r.type, r.name, r.state) for r in res.records]
