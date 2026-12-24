"""The one outbound gate (contract "Outbound policy", R68-R70): check_target, copy, caps."""

import re
from pathlib import Path

import pytest

from app import netpolicy
from app.netpolicy import (
    EMAIL_CAPS,
    NETWORK_CAPS,
    REFUSAL_COPY,
    Decision,
    NetworkCaps,
    check_target,
    dns_live_allowed,
    network_switch,
    scope_of,
)

DATA = Path(netpolicy.__file__).with_name("netpolicy_data")

ALLOW_LOOP, ALLOW_PRIV = Decision(True, "loopback", False), Decision(True, "private", False)
PUBLIC, NAME_OK = Decision(True, "public", True), Decision(True, "name_ok", False)


def refused(code):
    return Decision(False, code, False)


@pytest.mark.parametrize(
    "target,expected",
    [
        ("127.0.0.1", ALLOW_LOOP),
        ("::1", ALLOW_LOOP),
        ("[::1]", ALLOW_LOOP),
        ("localhost", ALLOW_LOOP),
        ("api.localhost", ALLOW_LOOP),
        ("10.0.0.5", ALLOW_PRIV),
        ("192.168.1.20", ALLOW_PRIV),
        ("100.100.1.1", ALLOW_PRIV),
        ("fd12::1", ALLOW_PRIV),
        ("203.0.113.5", PUBLIC),
        ("93.184.216.34", PUBLIC),
        ("0.0.0.0", refused("not_a_host")),
        ("224.0.0.1", refused("not_a_host")),
        ("255.255.255.255", refused("not_a_host")),
        ("::", refused("not_a_host")),
        ("ff02::1", refused("not_a_host")),
        ("169.254.169.254", refused("link_local")),
        ("::ffff:169.254.169.254", refused("link_local")),
        ("fe80::1", refused("link_local")),
        ("fd00:ec2::254", refused("link_local")),
        ("fe80::1%en0", refused("invalid")),
        ("", refused("invalid")),
        ("http://x", refused("invalid")),
        ("metadata.google.internal", refused("metadata")),
        ("instance-data", refused("metadata")),
        ("8.8.8.8", refused("third_party")),
        ("2606:4700:4700::1111", refused("third_party")),
        ("google.com", refused("third_party")),
        ("WWW.GitHub.com", refused("third_party")),
        ("mail.google.co.uk.", refused("third_party")),
        ("foo.vercel.app", refused("hosted_platform")),
        ("user.github.io", refused("hosted_platform")),
        ("MyApp.Vercel.App.", refused("hosted_platform")),
        ("bucket.s3.amazonaws.com", refused("hosted_platform")),
        ("notgithub.com", NAME_OK),
        ("x.myshopify.com", refused("hosted_platform")),
        ("shopify.com.evil.example", NAME_OK),
        ("nas.local", NAME_OK),
        ("google.com..", refused("invalid")),
        (".github.io", refused("invalid")),
        ("[foo]", refused("invalid")),
        ("[fe80::1]", refused("link_local")),
        ("::ffff:127.0.0.1", ALLOW_LOOP),
        ("172.31.255.255", ALLOW_PRIV),
        ("172.32.0.1", PUBLIC),
        ("instance-data.ec2.internal", refused("metadata")),
        ("1.1.1.1", refused("third_party")),
    ],
)
def test_network_targets(target, expected):
    assert check_target("network", target) == expected


@pytest.mark.parametrize(
    "name,code",
    [
        ("shop.dev", "public"),
        ("_spf.google.com", "public"),
        ("xn--bcher-kva.de", "public"),
        ("example.com", "reserved_name"),
        ("mail.example.org", "reserved_name"),
        ("shop.local", "reserved_name"),
        ("x.home.arpa", "reserved_name"),
        ("printer.lan", "reserved_name"),
        ("acme.test", "reserved_name"),
        ("corp.internal", "reserved_name"),
        ("192.0.2.1", "ip_literal"),
        ("::1", "ip_literal"),
        ("localhost", "invalid"),
        ("bücher.de", "invalid"),
        ("-a.com", "invalid"),
        ("a.123", "invalid"),
        ("a" * 64 + ".com", "invalid"),
    ],
)
def test_email_names(name, code):
    d = check_target("email", name)
    assert (
        d.reason_code == code and d.allowed is (code == "public") and d.needs_confirmation is False
    )


def test_unknown_kind_is_a_programming_error():
    with pytest.raises(ValueError):
        check_target("ftp", "x.com")


def _entries(name):
    lines = (DATA / name).read_text("utf-8").splitlines()
    return [line for line in lines if line and not line.startswith("#")]


def test_refusal_lists_are_sorted_unique_and_disjoint():
    third = _entries("third_party.txt")
    hosting = _entries("hosting_suffixes.txt")
    assert len(third) == 80 and third == sorted(set(third))
    assert len(hosting) == 40 and hosting == sorted(set(hosting))
    for e in third + hosting:
        assert re.fullmatch(r"[a-z0-9-]+(\.[a-z0-9-]+){1,2}", e), e
    assert not [
        (h, t)
        for h in hosting
        for t in third
        if h == t or h.endswith("." + t) or t.endswith("." + h)
    ]


def test_scope_and_refusal_copy():
    assert scope_of(check_target("network", "10.0.0.5")) == "private"
    assert scope_of(check_target("network", "nas.local")) is None
    assert REFUSAL_COPY["third_party"] == (
        403,
        "third_party_target",
        "This address belongs to a large online service, not to you",
    )
    assert (
        REFUSAL_COPY["metadata"]
        == REFUSAL_COPY["link_local"]
        == (403, "target_forbidden", "VibeScan never checks link-local or cloud metadata addresses")
    )
    assert set(REFUSAL_COPY) == {
        "not_a_host",
        "link_local",
        "metadata",
        "third_party",
        "hosted_platform",
        "invalid",
    }


def test_caps_match_the_contract():
    assert NETWORK_CAPS["public"] == NetworkCaps(4, 0.050, 2.0, 1, 250, 100, 1, 24)
    assert (NETWORK_CAPS["loopback"].max_targets, NETWORK_CAPS["private"].min_interval_s) == (
        5,
        0.010,
    )
    assert EMAIL_CAPS.max_queries_per_scan == 120 and EMAIL_CAPS.wall_s == 60.0
    assert EMAIL_CAPS.spf_max_depth == 10 and EMAIL_CAPS.max_concurrency == 8


def test_network_switch_and_dns_opt_in(settings):
    assert network_switch(settings, {"network_enabled": True}) == Decision(True, "enabled", False)
    assert network_switch(settings, {"network_enabled": False}) == Decision(
        False, "disabled", False
    )
    off = settings.model_copy(update={"network_off": True})
    assert network_switch(off, {"network_enabled": True}) == Decision(False, "hard_off", False)
    assert dns_live_allowed({"allow_dns_live": True}) and not dns_live_allowed({})
