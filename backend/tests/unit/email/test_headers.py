"""Pasted email header block: spec §5.7 vectors H1-H4."""

from app.email.headers import header_issues, header_selectors, parse_headers

SIG = "DKIM-Signature: v=1; a=rsa-sha256; d=shop.dev; s=google;\n\th=from:subject; bh=abc=; b=xyz"


def test_selector_from_a_signature():  # H1
    facts = parse_headers(SIG + "\nFrom: Shop <orders@shop.dev>")
    assert (
        header_selectors(facts, "shop.dev") == ["google"] and header_issues("shop.dev", facts) == []
    )


def test_failed_dmarc_result():  # H2
    facts = parse_headers(
        "Authentication-Results: mx.google.com;\n       dmarc=fail (p=NONE) header.from=shop.dev"
    )
    assert [
        (i.rule, i.params["method"], i.params["result"]) for i in header_issues("shop.dev", facts)
    ] == [("header.auth_failed", "dmarc", "fail")]


def test_not_aligned():  # H3
    text = (
        "From: a@shop.dev\nReturn-Path: <b@bounces.sendgrid.net>\n"
        "DKIM-Signature: v=1; a=rsa-sha256; d=sendgrid.net; s=smtpapi; b=x"
    )
    [issue] = header_issues("shop.dev", parse_headers(text))
    assert (issue.rule, issue.params["value"], issue.name) == (
        "header.not_aligned",
        "sendgrid.net, bounces.sendgrid.net",
        "message:shop.dev",
    )


def test_sha1_signature_and_caps():  # H4
    facts = parse_headers(
        "From: a@shop.dev\nDKIM-Signature: v=1; a=rsa-sha1; d=shop.dev; s=old; b=x"
    )
    assert [i.rule for i in header_issues("shop.dev", facts)] == ["header.dkim_sha1"]
    many = "\n".join(
        f"DKIM-Signature: v=1; a=rsa-sha256; d=shop.dev; s=s{i}; b=x" for i in range(9)
    )
    assert len(parse_headers(many).dkim) == 5
    assert (
        len(
            parse_headers("Authentication-Results: x; spf=pass " + "y" * 5000)
            .results[0]
            .props.get("raw", "")
        )
        <= 2048
    )


def test_microsoft_results_without_authserv_id():
    facts = parse_headers(
        "Authentication-Results: spf=fail (sender IP is 1.2.3.4) smtp.mailfrom=shop.dev;"
        " dkim=none (message not signed) header.d=none;"
        " dmarc=pass action=none header.from=shop.dev; compauth=fail reason=001\n"
        "ARC-Authentication-Results: i=1; mx.microsoft.com 1; spf=pass smtp.mailfrom=shop.dev"
    )
    assert [r.method for r in facts.results] == ["spf", "dkim", "dmarc", "compauth", "spf"]
    assert [
        (i.rule, i.params["method"], i.params["result"]) for i in header_issues("shop.dev", facts)
    ] == [("header.auth_failed", "spf", "fail")]
