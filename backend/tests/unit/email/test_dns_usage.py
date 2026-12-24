"""`app/email/**` uses only the allowed dnspython calls (spec §6.1, §14.1; Global Constraints)."""

from pathlib import Path

from app.email import harvest, selectors

FORBIDDEN = (
    "dns.resolver.resolve",
    "resolve_address",
    ".query(",
    "dns.query.",
    "dns.zone",
    "dns.xfr",
    "socket.",
    "getaddrinfo",
    "import socket",
    "cryptography",
)
APP = Path(__file__).resolve().parents[3] / "app"
APP_EMAIL = APP / "email"
# Besides the spec §6.1 calls, `dns.asyncbackend.DatagramSocket` is allowed: live.py subclasses
# it to hand the UDP query a datagram endpoint connected to the resolver (`remote_addr`, R100).
ALLOWED_EXTRA = ("dns.asyncbackend.DatagramSocket",)


def scanned() -> list[Path]:
    return [*sorted(APP_EMAIL.rglob("*.py")), APP / "api" / "email.py"]


def test_app_email_uses_only_the_allowed_dnspython_calls():
    files = scanned()
    assert all(p.is_file() for p in files) and files[-1].name == "email.py"
    bad = [
        f"{p.relative_to(APP)}: {word}"
        for p in files
        for word in FORBIDDEN
        if word in p.read_text("utf-8")
    ]
    assert bad == []
    asyncbackend = {
        line.strip()
        for p in files
        for line in p.read_text("utf-8").splitlines()
        if "dns.asyncbackend." in line and not line.strip().startswith("#")
    }
    assert {use for use in asyncbackend if not use.startswith("import ")} == {
        f"class _ConnectedUdp({ALLOWED_EXTRA[0]}):"
    }
    live = (APP_EMAIL / "live.py").read_text("utf-8")
    assert live.count("Resolver(configure=True)") == 1
    assert "dns.asyncquery.udp" in live and "dns.asyncquery.tcp" in live


def test_harvest_provider_names_match_the_selector_table():
    assert {name for _, name in harvest.PROVIDER_HINTS} == set(selectors.PROVIDER_SELECTORS)
