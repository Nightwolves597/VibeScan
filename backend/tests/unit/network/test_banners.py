from app.network.banners import (
    BANNER_BYTES,
    BANNER_TIMEOUT_S,
    BannerFacts,
    banner_complete,
    identify_banner,
    parse_banner,
    sanitise,
)
from tests.fakes import netbox as fk


def test_limits():
    assert (BANNER_BYTES, BANNER_TIMEOUT_S) == (1024, 2.0)


def test_ssh_banner_gives_product_and_version():
    got = parse_banner("ssh", b"SSH-2.0-OpenSSH_9.6\r\n")
    assert got == BannerFacts("ssh", "OpenSSH", "9.6", "SSH-2.0-OpenSSH_9.6", {})


def test_ssh_banner_with_comment_and_no_underscore():
    got = parse_banner("unknown", b"SSH-2.0-OpenSSH_9.6p1 Ubuntu-3ubuntu13\r\n")
    assert (got.service, got.product, got.version) == ("ssh", "OpenSSH", "9.6p1")
    other = parse_banner("ssh", b"SSH-2.0-Cisco-1.25\r\n")
    assert (other.product, other.version) == ("Cisco", "1.25")


def test_vnc_banner_records_the_rfb_version():
    got = parse_banner("vnc", b"RFB 003.008\n")
    assert got.facts == {"rfb": "003.008"} and got.service == "vnc"


def test_ftp_and_smtp_220_banners_follow_the_plan_service():
    assert parse_banner("ftp", b"220 fake ftpd ready\r\n").service == "ftp"
    assert parse_banner("submission", b"220 fake.smtp ESMTP\r\n").service == "smtp"
    assert parse_banner("unknown", b"220 mail.test ESMTP Postfix\r\n").service == "smtp"
    assert parse_banner("unknown", b"220 (vsFTPd 3.0.5)\r\n").service == "ftp"


def test_known_products_are_named():
    got = parse_banner("ftp", b"220 (vsFTPd 3.0.5)\r\n")
    assert (got.product, got.version) == ("vsFTPd", "3.0.5")
    got = parse_banner("smtp", b"220 mail.test ESMTP Postfix (Ubuntu)\r\n")
    assert (got.product, got.version) == ("Postfix", None)


def test_pop3_and_imap_greetings():
    assert parse_banner("pop3", b"+OK fake\r\n").service == "pop3"
    assert parse_banner("imap", b"* OK fake\r\n").service == "imap"
    assert parse_banner("imaps", b"* OK [CAPABILITY IMAP4rev1] ready\r\n").service == "imap"


def test_mysql_greeting_gives_version_and_ssl_flag():
    plain = parse_banner("mysql", fk.mysql_greeting())
    assert (plain.service, plain.product, plain.version) == ("mysql", "MySQL", "8.0.36")
    assert plain.facts == {"mysql_ssl": False} and plain.banner == "8.0.36"
    assert parse_banner("unknown", fk.mysql_greeting(ssl=True)).facts == {"mysql_ssl": True}


def test_telnet_negotiation_or_login_prompt():
    for data in (b"\xff\xfd\x01login: ", b"\xff\xfb\x01", b"Ubuntu 24.04\r\nlogin: "):
        got = parse_banner("unknown", data)
        assert (got.service, got.facts) == ("telnet", {"telnet": True})


def test_unrecognised_banner_keeps_the_plan_service():
    got = parse_banner("unknown", b"hello there\r\n")
    assert got == BannerFacts("unknown", None, None, "hello there", {})


def test_only_a_matching_rule_identifies_a_greeting():
    for service, data in (
        ("pop3", b"hello there\r\n"),
        ("imap", b"garbage\r\n"),
        ("smtp", b"554 no service\r\n"),
        ("ftp", b"\x00\x01binary\n"),
        ("ssh", b""),
    ):
        assert identify_banner(service, data) is None
        assert parse_banner(service, data).service == service
    assert identify_banner("ftp", b"220 fake ftpd ready\r\n").service == "ftp"
    assert identify_banner("smtp", b"220 fake ftpd ready\r\n").service == "smtp"
    assert identify_banner("pop3", b"+OK fake\r\n") == parse_banner("pop3", b"+OK fake\r\n")


def test_control_and_bidi_characters_are_escaped():
    got = parse_banner("unknown", b"\x1b[31mred\x1b[0m \xe2\x80\xae evil\r\n")
    assert "\x1b" not in got.banner and "\u202e" not in got.banner and "\x80" not in got.banner
    assert got.banner.startswith("\\x1b[31mred\\x1b[0m")
    assert sanitise("x\u202ey".encode()) == "x\u00e2\\x80\u00aey"  # latin-1: C1 escaped


def test_a_5_kib_banner_stores_at_most_200_characters():
    got = parse_banner("unknown", b"A" * 5120)
    assert len(got.banner) <= 200
    assert len(sanitise(b"\x01" * 5120)) <= 200
    assert sanitise(b"\x01" * 5120).endswith("\\x01")  # never a half escape


def test_banner_complete():
    assert banner_complete(b"SSH-2.0-OpenSSH_9.6\r\n")
    assert not banner_complete(b"SSH-2.0-Open")
    assert not banner_complete(b"220-first\r\n")
    assert banner_complete(b"220-first\r\n220 last\r\n")
    assert banner_complete(b"\xff\xfd\x01login: ")
    greeting = fk.mysql_greeting()
    assert banner_complete(greeting) and not banner_complete(greeting[:20])
