"""Domain names, owner names, selectors and the registrable-domain guess (spec §5.8)."""

import pytest

from app.email.names import (
    NameRefused,
    normalise_domain,
    normalise_target,
    owner_name,
    registrable,
    valid_selector,
)


@pytest.mark.parametrize(
    "raw,live,out",
    [
        (" @Shop.DEV. ", True, "shop.dev"),
        ("bücher.de", True, "xn--bcher-kva.de"),
        ("Bücher.example", False, "xn--bcher-kva.example"),
        ("example.com", False, "example.com"),
        ("shop.local", False, "shop.local"),
        ("mail.shop.dev", True, "mail.shop.dev"),
    ],
)
def test_idna(raw, live, out):
    assert normalise_domain(raw, live=live) == out


@pytest.mark.parametrize(
    "raw,live,code",
    [
        ("example.com", True, "reserved_name"),
        ("shop.local", True, "reserved_name"),
        ("x.home.arpa", True, "reserved_name"),
        ("printer.lan", True, "reserved_name"),
        ("192.0.2.1", False, "ip_literal"),
        ("::1", True, "ip_literal"),
        ("localhost", False, "invalid_name"),
        ("a..dev", False, "invalid_name"),
        ("-a.dev", False, "invalid_name"),
        ("a.123", False, "invalid_name"),
        ("a" * 64 + ".dev", False, "invalid_name"),
        ("x." * 126 + "dev", False, "invalid_name"),
        ("user@shop.dev", False, "invalid_name"),
        ("shop.dev/x", False, "invalid_name"),
        ("_spf.shop.dev", False, "invalid_name"),
    ],
)
def test_refused_names(raw, live, code):
    with pytest.raises(NameRefused) as exc:
        normalise_domain(raw, live=live)
    assert exc.value.code == code and exc.value.message.startswith(exc.value.name + " ")


def test_targets_allow_one_service_label_but_never_private_names():
    assert normalise_target("_spf.Google.com.") == "_spf.google.com"
    with pytest.raises(NameRefused) as exc:
        normalise_target("internal.corp")
    assert exc.value.code == "reserved_name"


def test_owner_names_and_selectors():
    assert owner_name("shop.dev", "dkim", selector="s1") == "s1._domainkey.shop.dev"
    assert (
        owner_name("shop.dev", "report", rua_domain="vendor.dev")
        == "shop.dev._report._dmarc.vendor.dev"
    )
    assert [owner_name("shop.dev", p) for p in ("dmarc", "mta_sts", "tls_rpt", "bimi", "apex")] == [
        "_dmarc.shop.dev",
        "_mta-sts.shop.dev",
        "_smtp._tls.shop.dev",
        "default._bimi.shop.dev",
        "shop.dev",
    ]
    assert valid_selector("selector1") and valid_selector("k1.mail") and not valid_selector("a_b")
    with pytest.raises(ValueError):
        owner_name("shop.dev", "dkim", selector="../x")


@pytest.mark.parametrize(
    "name,org",
    [
        ("a.b.example.co.uk", "example.co.uk"),
        ("mail.shop.dev", "shop.dev"),
        ("shop.dev", "shop.dev"),
        ("dept.x.gov.pk", "x.gov.pk"),
        ("m.shop.com.au", "shop.com.au"),
    ],
)
def test_registrable(name, org):
    assert registrable(name) == org
