"""Plain-English explained terms of each record (spec §8.5, M6-B07)."""

import pytest

from app.email.explain import explain_record
from app.email.model import Issue, Observations, RecordObs
from app.email.spf import spf_walk
from tests.unit.email.vectors import GOOGLE, KEYS, NET


def r(type_, name, *values, state="found", source="pasted"):
    return RecordObs(type_, name, state, source, tuple(values))


def test_pinned_meanings():
    walk = spf_walk(
        "shop.dev",
        Observations([r("spf", "shop.dev", "v=spf1 include:_spf.google.com ~all"), GOOGLE, *NET]),
    )
    terms = explain_record("spf", "v=spf1 include:_spf.google.com ~all", [], walk=walk)
    assert [(t.text, t.meaning) for t in terms[1:]] == [
        (
            "include:_spf.google.com",
            "Also allows the servers listed by _spf.google.com (Google Workspace). 1 lookup, plus 3 inside it.",
        ),
        ("~all", "Mail from any other server: soft fail (usually delivered, marked suspicious)."),
    ]
    dm = {
        t.text: t.meaning
        for t in explain_record("dmarc", "v=DMARC1; p=none; rua=mailto:d@example.com", [])
    }
    assert dm["p=none"] == "Policy: only report failures, deliver anyway."
    assert dm["rua=mailto:d@example.com"] == "Send daily summary reports to d@example.com."
    key = explain_record("dkim", f"v=DKIM1; p={KEYS['rsa2048_spki']}", [])[-1]
    assert key.meaning == "RSA public key, 2048 bits."


@pytest.mark.parametrize(
    "value",
    [
        "v=spf1 +all",
        "v=spf1 -all",
        "v=spf1 ?all",
        "v=spf1 a mx ptr ip4:192.0.2.1 ip6:2001:db8::1 exists:x.dev redirect=y.dev exp=z.dev foo=bar",
    ],
)
def test_every_spf_term_has_a_meaning(value):
    assert all(0 < len(t.meaning) <= 200 for t in explain_record("spf", value, []))


def test_every_dmarc_and_dkim_tag_has_a_meaning():
    dmarc = (
        "v=DMARC1; p=reject; sp=none; np=reject; pct=50; rua=mailto:a@x.dev; ruf=mailto:b@x.dev; "
        "adkim=s; aspf=r; fo=1; rf=afrf; ri=86400; t=y; zz=1"
    )
    dkim = "v=DKIM1; h=sha256; k=rsa; n=note; p=; s=email; t=y:s"
    for value, kind in ((dmarc, "dmarc"), (dkim, "dkim")):
        assert all(0 < len(t.meaning) <= 200 for t in explain_record(kind, value, []))


def test_a_rule_highlights_its_term_and_caps():
    issue = Issue("spf.all_pass", "shop.dev", "spf", "shop.dev", {}, "v=spf1 +all")
    assert explain_record("spf", "v=spf1 +all", [issue])[-1].rule == "spf.all_pass"
    assert len(explain_record("spf", "v=spf1 " + "ip4:192.0.2.1 " * 60 + "-all", [])) == 40


def test_an_unreadable_key_is_never_called_a_key():
    for value in ("v=DKIM1; k=ed25519; p=!!!", "v=DKIM1; k=ed25519; p=eHh4", "v=DKIM1; p=!!!"):
        meaning = explain_record("dkim", value, [])[-1].meaning
        assert meaning.startswith("The key could not be read"), value
    assert explain_record("spf", "v=spf1 mx -all", [])[1].meaning == (
        "Allows the incoming mail servers (MX hosts) of this domain to send. 1 lookup."
    )


def test_dmarc_and_dkim_issues_highlight_the_tag_that_names_them():
    def issue(rule, record):
        return Issue(rule, "shop.dev", record, "_dmarc.shop.dev", {}, "")

    terms = explain_record(
        "dmarc",
        "v=DMARC1; p=quarantine; pct=50",
        [issue("dmarc.p_quarantine", "dmarc"), issue("dmarc.pct_partial", "dmarc")],
    )
    assert [t.rule for t in terms] == [None, "dmarc.p_quarantine", "dmarc.pct_partial"]
    terms = explain_record(
        "dkim", f"v=DKIM1; p={KEYS['rsa1024_spki']}", [issue("dkim.key_1024", "dkim")]
    )
    assert [t.rule for t in terms] == [None, "dkim.key_1024"]
    assert len(terms[-1].text) <= 120 and terms[-1].text.endswith("…")
