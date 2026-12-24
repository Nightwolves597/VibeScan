import pytest

from app.errors import ApiError
from app.network import gate
from app.network.gate import (
    HINT_IPV4,
    HINT_ONE,
    HINT_PORT,
    HINT_SPELLING,
    HINT_URL,
    INVALID_MESSAGE,
    normalise,
    parse_host,
)


@pytest.mark.parametrize(
    ("raw", "text", "ip"),
    [
        ("NAS.Local.", "nas.local", None),
        ("192.168.1.20", "192.168.1.20", "192.168.1.20"),
        ("[::1]", "::1", "::1"),
        ("bücher.example", "xn--bcher-kva.example", None),
        ("localhost", "localhost", None),
    ],
)
def test_accepted(raw, text, ip):
    assert (parse_host(raw).text, parse_host(raw).ip) == (text, ip)


@pytest.mark.parametrize(
    ("raw", "hint"),
    [
        ("http://nas.local", HINT_URL),
        ("nas.local/admin", HINT_URL),
        ("user@nas", HINT_URL),
        ("nas.local:8080", HINT_PORT),
        ("[::1]:8080", HINT_PORT),
        ("10.0.0.0/24", HINT_ONE),
        ("10.0.0.1-9", HINT_ONE),
        ("*", HINT_ONE),
        ("a.lan,b.lan", HINT_ONE),
        ("nas local", HINT_ONE),
        ("", HINT_SPELLING),
        ("a" * 254, HINT_SPELLING),
        ("nas‮.local", HINT_SPELLING),
        ("fe80::1%en0", HINT_SPELLING),
        ("-nas.local", HINT_SPELLING),
        ("a" * 64 + ".lan", HINT_SPELLING),
    ],
)
def test_refused_with_a_hint(raw, hint):
    with pytest.raises(ApiError) as exc:
        parse_host(raw)
    assert (exc.value.status, exc.value.code, exc.value.hint) == (422, "invalid_target", hint)


@pytest.mark.parametrize(
    ("raw", "text", "ip"),
    [
        ("  Router.LAN  ", "router.lan", None),
        ("2001:DB8:0:0::1", "2001:db8::1", "2001:db8::1"),
        ("[2001:db8::1]", "2001:db8::1", "2001:db8::1"),
        ("app.localhost", "app.localhost", None),
        ("my-nas.home.arpa", "my-nas.home.arpa", None),
        ("a" * 63 + ".lan", "a" * 63 + ".lan", None),
    ],
)
def test_more_accepted_forms(raw, text, ip):
    parsed = parse_host(raw)
    assert (parsed.text, parsed.ip) == (text, ip)


@pytest.mark.parametrize(
    ("raw", "hint"),
    [
        ("   ", HINT_SPELLING),
        ("nas\tlocal", HINT_SPELLING),
        ("nas.local?x", HINT_URL),
        ("nas.local#top", HINT_URL),
        ("1.2.3.4:80", HINT_PORT),
        ("2001:db8::/32", HINT_ONE),
        ("a.lan b.lan", HINT_ONE),
        ("nas_box.lan", HINT_SPELLING),
        ("nas-.lan", HINT_SPELLING),
        ("a..lan", HINT_SPELLING),
        ("nas.local:", HINT_SPELLING),
        ("fe80::zz", HINT_SPELLING),
        (".", HINT_SPELLING),
        ("nas.local..", HINT_SPELLING),
    ],
)
def test_more_refusals(raw, hint):
    with pytest.raises(ApiError) as exc:
        parse_host(raw)
    assert (exc.value.message, exc.value.hint) == (INVALID_MESSAGE, hint)


def test_normalise():
    assert normalise("  NAS.Local. ") == "nas.local"
    assert normalise("[::1]") == "::1"
    assert normalise("nas.local..") == "nas.local."


# I3: a name whose last label is all digits or 0x-hex is a legacy numeric address form that
# getaddrinfo (inet_aton) reads in octal or hex, so the device dialled would differ from the
# text attested (192.168.010.1 -> 192.168.8.1, 010.0.0.1 -> 8.0.0.1, 127.1 -> 127.0.0.1).
@pytest.mark.parametrize(
    "raw",
    [
        "127.1",
        "0x7f000001",
        "010.0.0.1",
        "192.168.010.1",
        "10.0.0.010",
        "2852039166",
        "0xa9fea9fe",
        "0X7F000001",
        "127.1.",
        "0x7f.1",
        "1.2.3.0x4",
        "256.1.1.1",
        "1.2.3.4.5",
        "0x",
    ],
)
def test_legacy_numeric_address_forms_are_refused(raw):
    with pytest.raises(ApiError) as exc:
        parse_host(raw)
    assert (exc.value.status, exc.value.code, exc.value.message, exc.value.hint) == (
        422,
        "invalid_target",
        INVALID_MESSAGE,
        "Type the address as four numbers from 0 to 255, like 192.168.1.20",
    )


def test_hint_ipv4_copy():
    assert gate.HINT_IPV4 == HINT_IPV4
    assert HINT_IPV4 == "Type the address as four numbers from 0 to 255, like 192.168.1.20"


# Minor 3: spec section 5.2 allows brackets only around an IPv6 literal.
@pytest.mark.parametrize(
    "raw",
    ["[nas.local]", "[127.0.0.1]", "[10.0.0.5]", "[localhost]", "[127.1]", " [NAS.Local] "],
)
def test_brackets_around_anything_but_ipv6_are_refused(raw):
    with pytest.raises(ApiError) as exc:
        parse_host(raw)
    assert (exc.value.code, exc.value.hint) == ("invalid_target", HINT_SPELLING)


@pytest.mark.parametrize(
    ("raw", "text", "ip"),
    [
        ("10.0.0.5", "10.0.0.5", "10.0.0.5"),
        ("[::1]", "::1", "::1"),
        ("[::1].", "::1", "::1"),
        ("[::ffff:127.0.0.1]", "::ffff:127.0.0.1", "::ffff:127.0.0.1"),
        ("nas.local", "nas.local", None),
        ("1password.lan", "1password.lan", None),
        ("0xdead.lan", "0xdead.lan", None),
        ("host.0xfoo", "host.0xfoo", None),
        ("10.0.0.5.nip.io", "10.0.0.5.nip.io", None),
    ],
)
def test_numeric_and_bracket_rules_leave_real_names_and_literals_alone(raw, text, ip):
    parsed = parse_host(raw)
    assert (parsed.text, parsed.ip) == (text, ip)
