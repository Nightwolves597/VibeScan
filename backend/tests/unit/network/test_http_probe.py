import re

from app.network.consoles import env_summary
from app.network.http_probe import host_header, http_request
from tests.fakes import netbox as fk
from tests.network_helpers import make_plan, transport_for

ROW = re.compile(r"http 127\.0\.0\.1:\d+ → 200 \(\d+ ms\) · GET /")


def test_host_header_names_the_typed_host_or_the_ip_and_a_non_default_port():
    assert host_header("nas.local", "10.0.0.5", 8080, "http") == "nas.local:8080"
    assert host_header(None, "::1", 443, "https") == "[::1]"
    assert host_header(None, "10.0.0.5", 80, "http") == "10.0.0.5"


async def test_one_ledger_row_per_request(netbox):
    netbox.add(fk.http_app(), plan_port=8080)
    plan = make_plan(netbox.slots())
    async with transport_for(plan) as t:
        resp = await http_request(
            t, "127.0.0.1", netbox.slots()[8080], scheme="http", host=None, path="/"
        )
    assert resp.status == 200 and resp.header("Server") == "fakehttpd/2.4.1"
    rows = [r.message for r in t.ledger.records]
    assert len(rows) == 1 and ROW.fullmatch(rows[0])
    totals = t.ledger.totals
    assert totals.rows == totals.connections and totals.http_requests == 1


def test_env_summary_keeps_secret_looking_names_only():
    assert env_summary(b"APP=1\nB_TOKEN=x\n") == {"keys": 2, "key_names": ["B_TOKEN"]}
    assert env_summary(b"<html>APP=1\nKEY=2</html>") == {"keys": 0, "key_names": []}


async def test_a_refused_connect_is_one_row_and_an_http_error(netbox):
    import pytest

    from app.network.http_probe import HttpError

    closed = netbox.close_slot(8080)
    plan = make_plan(netbox.slots())
    async with transport_for(plan) as t:
        with pytest.raises(HttpError) as caught:
            await http_request(t, "127.0.0.1", closed, scheme="http", host=None, path="/")
    # On Windows a connect to a closed loopback port retries its SYN for ~2 s, so it
    # hits the connect timeout instead of being refused; spec §6.2 treats both as closed.
    assert caught.value.reason in ("connect", "timeout")
    totals = t.ledger.totals
    assert (totals.rows, totals.connections, totals.http_requests) == (1, 1, 1)
    message = t.ledger.records[0].message
    assert message.startswith(f"http 127.0.0.1:{closed} → ") and (
        "refused" in message or "timeout" in message
    )


async def test_no_response_head_in_time_is_a_timeout_row(netbox, monkeypatch):
    import pytest

    from app.network import http_probe
    from app.network.http_probe import HttpError

    monkeypatch.setattr(http_probe, "HEADER_TIMEOUT_S", 0.2)
    netbox.add(fk.silent(), plan_port=8080)
    plan = make_plan(netbox.slots())
    async with transport_for(plan) as t:
        with pytest.raises(HttpError) as caught:
            await http_request(
                t, "127.0.0.1", netbox.slots()[8080], scheme="http", host=None, path="/"
            )
    assert caught.value.reason == "timeout"
    assert re.fullmatch(
        r"http 127\.0\.0\.1:\d+ → error \(\d+ ms\) · timeout", t.ledger.records[0].message
    )
    assert t.ledger.totals.rows == t.ledger.totals.connections == 1


async def test_a_response_head_over_16_kib_is_too_large(netbox):
    import pytest

    from app.network.http_probe import HttpError

    netbox.add(fk.http_routes({"/": (200, {"X-Pad": "a" * 20000}, b"hi")}), plan_port=8080)
    plan = make_plan(netbox.slots())
    async with transport_for(plan) as t:
        with pytest.raises(HttpError) as caught:
            await http_request(
                t, "127.0.0.1", netbox.slots()[8080], scheme="http", host=None, path="/"
            )
    assert caught.value.reason == "too_large"
    assert t.ledger.totals.bytes_in <= 16384


async def test_head_and_status_only_requests_read_no_body(netbox):
    netbox.add(fk.http_big(), plan_port=8000)
    plan = make_plan(netbox.slots())
    real = netbox.slots()[8000]
    async with transport_for(plan) as t:
        head = await http_request(
            t, "127.0.0.1", real, scheme="http", host=None, path="/", method="HEAD"
        )
        status_only = await http_request(
            t, "127.0.0.1", real, scheme="http", host=None, path="/", read_body=False
        )
    assert (head.status, head.body, head.truncated) == (200, b"", False)
    assert head.header("content-length") == str(fk.BIG_BODY_BYTES)
    assert (status_only.status, status_only.body) == (200, b"")
    assert t.ledger.totals.bytes_in < 16384 * 2


async def test_https_sends_the_typed_host_as_sni_and_none_for_an_ip(netbox, pki):
    fake = netbox.add(fk.tls_http(pki.valid), plan_port=443)
    real = netbox.slots()[443]
    plan = make_plan(netbox.slots())
    async with transport_for(plan) as t:
        named = await http_request(
            t, "127.0.0.1", real, scheme="https", host="vibescan.test", path="/", host_port=443
        )
        bare = await http_request(t, "127.0.0.1", real, scheme="https", host=None, path="/")
    assert (named.status, bare.status) == (200, 200)
    assert fake.server_names == ["vibescan.test", None]
    assert fake.seen_headers[0]["host"] == "vibescan.test"
    assert fake.seen_headers[1]["host"] == f"127.0.0.1:{real}"


async def test_only_get_and_head_on_plain_paths():
    import pytest

    with pytest.raises(ValueError):
        await http_request(None, "127.0.0.1", 1, scheme="http", host=None, path="/", method="POST")
    with pytest.raises(ValueError):
        await http_request(None, "127.0.0.1", 1, scheme="http", host=None, path="/?q=1")


def test_length_buckets():
    from app.network.consoles import length_bucket

    assert [length_bucket(n) for n in (0, 1, 1023, 1024, 16383, 16384, 65535, 65536)] == [
        "0",
        "<1k",
        "<1k",
        "<16k",
        "<16k",
        "<64k",
        "<64k",
        "64k+",
    ]
