import socket
import ssl
import time
from datetime import UTC, datetime

import pytest
from cryptography import x509

from tests.fakes import netbox as fk
from tests.fakes.netbox import (
    NetBox,
    VulnerableBox,
    http_app,
    http_limited,
    redis,
    silent,
    ssh,
    tls_http,
)


def talk(port, data=b"", timeout=2.0):
    with socket.create_connection(("127.0.0.1", port), timeout=timeout) as s:
        if data:
            s.sendall(data)
        try:
            return s.recv(1024)
        except TimeoutError:
            return b""


def get(port, path, method="GET"):
    with socket.create_connection(("127.0.0.1", port), timeout=2) as s:
        s.sendall(f"{method} {path} HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n".encode())
        out = b""
        while chunk := s.recv(65536):
            out += chunk
    return out


def status(raw):
    return int(raw.split(b"\r\n", 1)[0].split()[1])


def test_banners_replies_and_what_the_fake_received(netbox):
    sh = netbox.add(ssh(), plan_port=22)
    r = netbox.add(redis(), plan_port=6379)
    assert talk(sh.port).startswith(b"SSH-2.0-OpenSSH_9.6\r\n")
    assert talk(r.port, b"PING\r\n") == b"+PONG\r\n"
    assert r.received_all == b"PING\r\n" and r.violations == []
    assert netbox.slots() == {22: sh.port, 6379: r.port}
    assert netbox.slots_env() == f"22={sh.port},6379={r.port}"


def test_http_app_routes_requests_and_violations(netbox):
    app = netbox.add(http_app(), plan_port=8080)
    env = get(app.port, "/.env")
    assert status(env) == 200 and b"JWT_SECRET=fake-jwt-secret-value" in env
    assert status(get(app.port, "/nope")) == 404
    assert app.requests == [("GET", "/.env"), ("GET", "/nope")] and app.violations == []
    get(app.port, "/x?q=1", method="POST")
    assert app.violations == ["POST /x?q=1"]


def test_http_limited_answers_429_after_the_limit(netbox):
    lim = netbox.add(http_limited(limit=5), plan_port=80)
    codes = [status(get(lim.port, "/login")) for _ in range(6)]
    assert codes == [200, 200, 200, 200, 200, 429]
    assert b"Retry-After: 30" in get(lim.port, "/login")


def test_silent_never_speaks_and_open_connections_are_counted(netbox):
    s = netbox.add(silent(), plan_port=22)
    conn = socket.create_connection(("127.0.0.1", s.port), timeout=2)
    conn.settimeout(0.3)
    with pytest.raises(TimeoutError):
        conn.recv(1)
    assert s.open_now == 1
    conn.close()
    time.sleep(0.2)
    assert (s.open_now, s.peak_concurrent) == (0, 1)


def test_a_closed_slot_refuses(netbox):
    port = netbox.close_slot(3306)
    with pytest.raises(OSError):  # refused; on Windows loopback possibly after ~1 s of SYN retries
        socket.create_connection(("127.0.0.1", port), timeout=2.5)
    assert netbox.slots()[3306] == port


def test_pki_properties(pki):
    now = datetime.now(UTC)
    exp = x509.load_pem_x509_certificate(pki.expired_self_signed.cert_pem)
    assert exp.not_valid_after_utc < now and exp.issuer == exp.subject
    soon = x509.load_pem_x509_certificate(pki.expiring_7d.cert_pem)
    assert 6 <= (soon.not_valid_after_utc - now).days <= 7
    assert x509.load_pem_x509_certificate(pki.rsa1024.cert_pem).public_key().key_size == 1024
    san = (
        x509.load_pem_x509_certificate(pki.wrong_host.cert_pem)
        .extensions.get_extension_for_class(x509.SubjectAlternativeName)
        .value
    )
    assert san.get_values_for_type(x509.DNSName) == ["other.test"]


def test_tls_http_records_sni_and_sni_required_refuses_a_nameless_hello(netbox, pki):
    t = netbox.add(tls_http(pki.valid), plan_port=443)
    need = netbox.add(tls_http(pki.valid, require_sni=True), plan_port=8443)
    ctx = ssl.create_default_context(cadata=pki.ca_pem.decode())
    with socket.create_connection(("127.0.0.1", t.port)) as raw:
        with ctx.wrap_socket(raw, server_hostname="localhost") as s:
            s.sendall(b"GET / HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
            assert b" 200 " in s.recv(1024)
    assert t.server_names == ["localhost"]
    anon = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    anon.check_hostname, anon.verify_mode = False, ssl.CERT_NONE
    with socket.create_connection(("127.0.0.1", need.port)) as raw, pytest.raises(ssl.SSLError):
        anon.wrap_socket(raw, server_hostname=None).do_handshake()


def test_vulnerable_box_starts_every_acceptance_fake():
    with VulnerableBox() as box:
        assert set(box.slots()) == {
            21,
            22,
            23,
            25,
            80,
            443,
            2375,
            3306,
            5432,
            6379,
            8080,
            11211,
            27017,
        }
        assert box.closed_plan_ports == (3306, 27017)


# ---- beyond the brief: every factory's script, HTTP details, lifecycle and the CLI ----------


def converse(port, steps, timeout=2.0):
    """Read the banner (if any), then send each step and read its reply; returns the replies."""
    with socket.create_connection(("127.0.0.1", port), timeout=timeout) as s:
        s.settimeout(0.3)
        replies = []
        try:
            replies.append(s.recv(4096))
        except TimeoutError:
            replies.append(b"")
        s.settimeout(timeout)
        for step in steps:
            s.sendall(step)
            replies.append(s.recv(4096))
        s.settimeout(0.5)
        try:
            tail = s.recv(1)
        except TimeoutError:
            tail = None
    return replies, tail


SCRIPTS = [  # (factory, banner, [(sent, reply)], closes after the last step)
    (
        fk.ftp,
        b"220 fake ftpd ready\r\n",
        [
            (b"FEAT\r\n", b"211-Features:\r\n PASV\r\n UTF8\r\n211 End\r\n"),
            (b"QUIT\r\n", b"221 Bye\r\n"),
        ],
        True,
    ),
    (
        fk.smtp,
        b"220 fake.smtp ESMTP\r\n",
        [
            (
                b"EHLO vibescan.invalid\r\n",
                b"250-fake.smtp\r\n250-AUTH PLAIN LOGIN\r\n250 SIZE 1000000\r\n",
            ),
            (b"QUIT\r\n", b"221 2.0.0 Bye\r\n"),
        ],
        True,
    ),
    (
        fk.pop3,
        b"+OK fake\r\n",
        [(b"CAPA\r\n", b"+OK\r\nUSER\r\n.\r\n"), (b"QUIT\r\n", b"+OK bye\r\n")],
        True,
    ),
    (
        fk.imap,
        b"* OK fake\r\n",
        [
            (b"a1 CAPABILITY\r\n", b"* CAPABILITY IMAP4rev1 AUTH=PLAIN\r\na1 OK\r\n"),
            (b"a2 LOGOUT\r\n", b"* BYE\r\na2 OK\r\n"),
        ],
        True,
    ),
    (
        lambda: fk.redis(auth=True),
        b"",
        [(b"PING\r\n", b"-NOAUTH Authentication required.\r\n")],
        False,
    ),
    (fk.memcached, b"", [(b"version\r\n", b"VERSION 1.6.21\r\n")], False),
    (fk.postgres, b"", [(bytes.fromhex("0000000804d2162f"), b"N")], False),
]


@pytest.mark.parametrize(("factory", "banner", "steps", "closes"), SCRIPTS)
def test_every_scripted_exchange_is_exact(netbox, factory, banner, steps, closes):
    svc = netbox.add(factory(), plan_port=1000)
    replies, tail = converse(svc.port, [sent for sent, _ in steps])
    assert replies == [banner, *(reply for _, reply in steps)]
    assert tail == (b"" if closes else None)
    assert svc.received_all == b"".join(sent for sent, _ in steps) and svc.violations == []


@pytest.mark.parametrize(
    ("factory", "send", "flagged"),
    [
        (fk.redis, b"INFO\r\n", "b'INFO\\r\\n'"),
        (fk.memcached, b"stats\r\n", "b'stats\\r\\n'"),
        (fk.ssh, b"SSH-2.0-x\r\n", "b'SSH-2.0-x\\r\\n'"),
        (fk.telnet, b"\xff\xfc\x01", "b'\\xff\\xfc\\x01'"),
        (
            fk.postgres,
            b"\x00\x00\x00\x08\x00\x00\x00\x00",
            "b'\\x00\\x00\\x00\\x08\\x00\\x00\\x00\\x00'",
        ),
        (fk.silent, b"x", "b'x'"),
    ],
)
def test_bytes_outside_the_script_are_violations(netbox, factory, send, flagged):
    svc = netbox.add(factory(), plan_port=1000)
    talk(svc.port, send, timeout=0.5)
    deadline = time.monotonic() + 2
    while not svc.violations and time.monotonic() < deadline:
        time.sleep(0.02)
    assert svc.violations == [flagged]


def test_banner_only_services_and_the_mysql_greeting(netbox):
    assert talk(netbox.add(fk.telnet(), plan_port=23).port) == b"\xff\xfd\x01login: "
    assert talk(netbox.add(fk.vnc(), plan_port=5900).port) == b"RFB 003.008\n"
    for want_ssl, plan in ((False, 3306), (True, 3307)):
        greeting = talk(netbox.add(fk.mysql(ssl=want_ssl), plan_port=plan).port)
        assert int.from_bytes(greeting[:3], "little") == len(greeting) - 4 and greeting[4] == 10
        end = greeting.index(b"\x00", 5)
        assert greeting[5:end] == b"8.0.36"
        caps_low = int.from_bytes(greeting[end + 14 : end + 16], "little")
        assert bool(caps_low & 0x0800) is want_ssl


def test_head_headers_and_a_body_are_recorded(netbox):
    app = netbox.add(http_app(), plan_port=8080)
    head = get(app.port, "/.env", method="HEAD")
    assert status(head) == 200 and head.endswith(b"\r\n\r\n") and b"JWT_SECRET" not in head
    assert b"Server: fakehttpd/2.4.1" in head and b"X-Powered-By: Express" in head
    with socket.create_connection(("127.0.0.1", app.port), timeout=2) as s:
        s.sendall(b"GET /login HTTP/1.1\r\nHost: x\r\nUser-Agent: t\r\nContent-Length: 2\r\n\r\nhi")
        assert status(s.recv(65536)) == 200
    assert app.requests == [("HEAD", "/.env"), ("GET", "/login")]
    assert app.seen_headers[1] == {"host": "x", "user-agent": "t", "content-length": "2"}
    assert app.violations == ["GET /login"]


def test_http_factories(netbox):
    big = netbox.add(fk.http_big(), plan_port=8000)
    with socket.create_connection(("127.0.0.1", big.port), timeout=2) as s:
        s.sendall(b"GET / HTTP/1.1\r\nHost: x\r\n\r\n")
        assert b"Content-Length: 10485760\r\n" in s.recv(4096)
    red = netbox.add(fk.http_redirect(), plan_port=3000)
    assert b"Location: https://elsewhere.test/login" in get(red.port, "/")
    assert status(get(red.port, "/admin")) == 302 and b"Location: /login" in get(red.port, "/admin")
    dock = netbox.add(fk.docker(), plan_port=2375)
    assert get(dock.port, "/_ping").endswith(b"\r\n\r\nOK")
    assert get(dock.port, "/version").endswith(b'{"Version":"24.0.7","ApiVersion":"1.43"}')
    flaky = netbox.add(fk.http_flaky(fail_at=3), plan_port=81)
    assert [status(get(flaky.port, "/login")) for _ in range(4)] == [200, 200, 500, 500]
    rated = netbox.add(fk.http_rate_headers(), plan_port=82)
    assert b"RateLimit-Limit: 100\r\nRateLimit-Remaining: 99\r\n" in get(rated.port, "/login")
    spa = netbox.add(fk.http_spa(), plan_port=5173)
    assert get(spa.port, "/.env").endswith(b"<html><title>App</title><div id=root></div></html>")
    routes = netbox.add(fk.http_routes({"/x": (201, {"X-A": "1"}, b"made")}), plan_port=83)
    assert status(get(routes.port, "/x")) == 201 and status(get(routes.port, "/y")) == 404
    slow = netbox.add(fk.http_slow_login(slow_from=2, delay_s=0.3), plan_port=84)
    timings = []
    for _ in range(2):
        t0 = time.monotonic()
        get(slow.port, "/login")
        timings.append(time.monotonic() - t0)
    assert timings[0] < 0.25 <= 0.3 <= timings[1]
    assert all(svc.violations == [] for svc in netbox.services())


def test_a_weak_key_is_served_at_security_level_zero(netbox, pki):
    weak = netbox.add(tls_http(pki.rsa1024), plan_port=443)
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.check_hostname, ctx.verify_mode = False, ssl.CERT_NONE
    ctx.set_ciphers("DEFAULT:@SECLEVEL=0")
    with socket.create_connection(("127.0.0.1", weak.port), timeout=2) as raw:
        with ctx.wrap_socket(raw, server_hostname="localhost") as s:
            assert s.getpeercert(binary_form=True) == pki.rsa1024.der


def test_stop_keeps_the_slot_and_the_plan_port_can_be_served_again(netbox):
    first = netbox.add(redis(), plan_port=6379)
    with pytest.raises(ValueError):
        netbox.add(ssh(), plan_port=6379)
    netbox.stop(first)
    assert netbox.slots()[6379] == first.port and not first.running
    with pytest.raises(OSError):
        socket.create_connection(("127.0.0.1", first.port), timeout=2.5)
    second = netbox.add(redis(auth=True), plan_port=6379)
    assert netbox.service(6379) is second and netbox.slots()[6379] == second.port


def test_exit_closes_every_client_socket_within_one_second():
    with NetBox() as box:
        s = box.add(silent(), plan_port=22)
        conn = socket.create_connection(("127.0.0.1", s.port), timeout=2)
        deadline = time.monotonic() + 2
        while s.open_now == 0 and time.monotonic() < deadline:
            time.sleep(0.01)
        t0 = time.monotonic()
    try:
        assert conn.recv(1) == b""
    except ConnectionResetError:
        pass
    finally:
        conn.close()
    assert time.monotonic() - t0 < 1.0 and s.open_now == 0


def test_main_prints_the_slot_map_and_stops_on_ctrl_c(monkeypatch, capsys):
    def interrupt():
        raise KeyboardInterrupt

    monkeypatch.setattr(fk, "_serve_forever", interrupt)
    assert fk.main(["--serve"]) == 0
    out = capsys.readouterr().out
    assert "VIBESCAN_NETWORK_TEST_SLOTS=22=" in out and "closed" in out and "127.0.0.1:" in out
    assert fk.main([]) == 2
