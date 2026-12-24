import json
import logging
import socket
from collections.abc import Iterator

import pytest
from sqlalchemy import func, select, update

from app.config import get_settings
from app.db.models import Attestation, Finding, Scan, ScanEvent
from app.db.settings_store import write_settings
from app.jobs.events import EgressRow, ScanEvents
from app.jobs.runner import JobRunner
from tests import netguard
from tests.fakes import netbox as fk
from tests.helpers import wait_for_scan
from tests.netguard import RealNetworkBlocked
from tests.network_helpers import blocked_network_scans, no_blocked_network, seed_network_scan
from tests.seed import seed_scan
from tests.unit.network import conftest as network_fixtures

resolver = network_fixtures.resolver  # the name table fixture, imported explicitly
no_blocked_network = no_blocked_network  # autouse here: a guard refusal fails the test (I5)

H = {"X-VibeScan": "1"}
ATT = {"owned": True, "text_version": "net-v1", "retyped": "nas.local", "confirmed_public": False}
BODY = {"kind": "network", "target": {"mode": "host", "host": "nas.local"}, "attestation": ATT}


@pytest.fixture
def idle_worker(monkeypatch: pytest.MonkeyPatch) -> None:
    """The app's worker never claims a job: a created scan stays queued and dials nothing.

    For targets the suite must never reach (a LAN or internet address): the create path runs in
    full, the job never does. Request it before `client`.
    """
    monkeypatch.setattr(JobRunner, "_take", lambda self: None)


@pytest.fixture
def ssh_box(tmp_data_dir, monkeypatch: pytest.MonkeyPatch) -> Iterator[fk.NetBox]:
    """A loopback NetBox serving an SSH greeting on the port-22 slot; request it before `client`."""
    with fk.NetBox() as box:
        box.add(fk.ssh(), plan_port=22)
        monkeypatch.setenv("VIBESCAN_NETWORK_TEST_SLOTS", box.slots_env())
        get_settings.cache_clear()
        yield box
    get_settings.cache_clear()


def _egress_count(sf, scan_id: str) -> int:
    with sf() as s:
        return s.scalar(
            select(func.count())
            .select_from(ScanEvent)
            .where(ScanEvent.scan_id == scan_id, ScanEvent.type == "egress")
        )


def _adder(client):
    def add(host, confirm=True):
        return client.post(
            "/api/network/allowlist", json={"host": host, "confirm": confirm}, headers=H
        )

    return add


def test_policy_shape(client):
    p = client.get("/api/network/policy").json()
    assert (p["enabled"], p["hard_off"], p["wording"]["version"]) == (True, False, "net-v1")
    assert p["caps"]["public"] == {
        "concurrency": 4,
        "connections": 250,
        "http": 100,
        "tls": 24,
        "wall_s": 180.0,
    }
    assert len(p["ports"]) == 57 and p["never_send_ports"] == [
        102,
        502,
        515,
        631,
        5678,
        9100,
        20000,
        47808,
    ]


def test_allowlist_add_refuse_and_remove(client):
    add = _adder(client)
    assert add("VPS.example.net.").json() == {"allowlist": ["vps.example.net"]}
    assert add("vps.example.net").json() == {"allowlist": ["vps.example.net"]}
    assert add("other.example.net", False).json()["error"]["code"] == "confirmation_required"
    assert add("google.com").json()["error"]["code"] == "third_party_target"
    r = add("10.0.0.5")
    assert (r.status_code, r.json()["error"]["message"]) == (
        422,
        "Only internet addresses need to be on this list",
    )
    assert client.delete("/api/network/allowlist/vps.example.net", headers=H).json() == {
        "allowlist": []
    }
    assert client.delete("/api/network/allowlist/vps.example.net", headers=H).status_code == 404


def test_create_a_network_scan_through_the_api(idle_worker, client, session_factory, resolver):
    resolver["nas.local"] = ["192.168.1.20"]
    client.patch("/api/settings", json={"network_enabled": True}, headers=H)
    r = client.post("/api/scans", json=BODY, headers=H)
    assert r.status_code == 202
    sid = r.json()["scan_id"]
    scan = client.get(f"/api/scans/{sid}").json()
    assert (scan["kind"], scan["mode"], scan["display_name"], scan["project_id"]) == (
        "network",
        "network",
        "nas.local",
        None,
    )
    assert scan["status"] == "queued"  # the idle worker: 192.168.1.20 is never dialled (I5)
    assert "ips" not in scan["target"] and scan["target"]["rate_limit"] is False
    with session_factory() as s:
        a = s.scalars(select(Attestation)).one()
        assert (a.scan_id, a.target, a.retyped, a.confirmed_public, a.text_version) == (
            sid,
            "nas.local",
            True,
            False,
            "net-v1",
        )
    egress = client.get(f"/api/scans/{sid}/egress").json()
    assert egress["total"] == _egress_count(session_factory, sid) == 1  # the create-time lookup
    (lookup,) = egress["items"]
    assert (lookup["phase"], lookup["address"]) == ("queued", "nas.local")
    assert lookup["message"].startswith("resolve nas.local")  # no connection row: none dialled
    # R55: deleting the scan deletes its attestation (the host the user asked to remove).
    assert client.delete(f"/api/scans/{sid}", headers=H).status_code == 204
    assert client.get(f"/api/scans/{sid}").status_code == 404
    with session_factory() as s:
        assert s.scalar(select(func.count()).select_from(Attestation)) == 0


def test_a_name_on_this_computer_runs_through_the_worker(
    ssh_box, client, session_factory, resolver
):
    resolver["nas.local"] = ["127.0.0.1"]  # the job dials only the loopback box's slots
    r = client.post("/api/scans", json=BODY, headers=H)
    assert r.status_code == 202, r.text
    scan = wait_for_scan(client, r.json()["scan_id"], timeout_s=30)
    assert (scan["status"], scan["display_name"]) == ("done", "nas.local")
    egress = client.get(f"/api/scans/{scan['id']}/egress?limit=1000").json()
    assert egress["total"] == _egress_count(session_factory, scan["id"]) >= 1
    addresses = [i["address"] for i in egress["items"] if ":" in i["address"]]
    assert addresses and all(a.startswith("127.0.0.1:") for a in addresses)
    assert all(svc.violations == [] for svc in ssh_box.services())


def test_the_blocked_network_witness_sees_a_swallowed_refusal(
    no_blocked_network, session_factory, settings
):
    """Each witness `no_blocked_network` keeps, fed by hand; then cleared so this test passes."""
    with pytest.raises(RealNetworkBlocked):
        netguard._check("socket.connect", "192.168.1.20")
    with pytest.raises(RealNetworkBlocked):
        socket.getaddrinfo("nas.example.net", 80)
    try:
        raise RealNetworkBlocked("a hand-fed refusal")
    except RealNetworkBlocked:
        logging.getLogger("tests.witness").exception("a swallowed refusal")
    assert no_blocked_network == [
        "guard: socket.connect to '192.168.1.20'",
        "guard: getaddrinfo 'nas.example.net'",
        "log tests.witness: a swallowed refusal [RealNetworkBlocked]",
    ]
    net = seed_network_scan(session_factory, {"label": "x", "target_key": "x"}, status="failed")
    with session_factory() as s:
        s.execute(update(Scan).where(Scan.id == net).values(error_text="RealNetworkBlocked: x"))
        s.commit()
    assert blocked_network_scans(settings.db_path) == [f"scan {net}: error_text"]
    with session_factory() as s:
        s.execute(update(Scan).where(Scan.id == net).values(error_text=None))
        s.commit()
    assert blocked_network_scans(settings.db_path) == []
    no_blocked_network.clear()


def test_results_and_egress_endpoints(client, session_factory):
    code = seed_scan(session_factory, None)
    net = seed_network_scan(
        session_factory, {"label": "nas.local", "target_key": "nas.local", "scope": "private"}
    )
    assert client.get(f"/api/scans/{code}/network").json()["error"]["code"] == "not_a_network_scan"
    assert client.get("/api/scans/nope/network").status_code == 404
    body = client.get(f"/api/scans/{net}/network").json()
    assert body["targets"] == [] and body["attestation"]["scope"] == "private"
    assert client.get(f"/api/scans/{net}/egress?limit=1001").status_code == 422
    assert client.get(f"/api/scans/{net}/egress").json() == {"total": 0, "items": []}


# -- the create endpoint's refusals (the M5-B05 table, through POST /api/scans) -----------------


def _body(host=None, **att):
    target = {"mode": "this_machine"} if host is None else {"mode": "host", "host": host}
    retyped = att.pop("retyped", host)
    return {"kind": "network", "target": target, "attestation": {**ATT, "retyped": retyped, **att}}


CREATE_ERRORS = [
    (_body("nas.local"), {"network_enabled": False}, 403, "network_disabled"),
    ({**_body("nas.local"), "attestation": None}, {}, 422, "attestation_required"),
    (_body("nas.local", text_version="net-v0"), {}, 409, "attestation_outdated"),
    ({**_body("nas.local"), "project_id": "p1"}, {}, 422, "validation_error"),
    (_body("http://nas.local"), {}, 422, "invalid_target"),
    (_body("nas.local", retyped="nas.lan"), {}, 422, "target_mismatch"),
    (_body("169.254.169.254"), {}, 403, "target_forbidden"),
    (_body("www.github.com"), {}, 403, "third_party_target"),
    (_body("MyApp.Vercel.App."), {}, 403, "hosted_platform"),
    (_body("ghost.lan"), {}, 422, "target_unresolved"),
    (_body("203.0.113.5"), {}, 403, "public_not_allowed"),
    (
        _body("203.0.113.5"),
        {"network_allowlist": ["203.0.113.5"]},
        409,
        "public_confirmation_required",
    ),
]


@pytest.mark.parametrize(
    ("payload", "stored", "status", "code"), CREATE_ERRORS, ids=[c[3] for c in CREATE_ERRORS]
)
def test_every_create_error_has_its_envelope(
    client, session_factory, resolver, payload, stored, status, code
):
    resolver.update({"nas.local": ["192.168.1.20"], "mixed.test": ["10.0.0.5", "169.254.169.254"]})
    if stored:
        write_settings(session_factory, stored)
    r = client.post("/api/scans", json=payload, headers=H)
    err = r.json()["error"]
    assert (r.status_code, err["code"]) == (status, code)
    assert err["message"] and err["hint"]
    with session_factory() as s:
        assert s.scalar(select(func.count()).select_from(Scan)) == 0
        assert s.scalar(select(func.count()).select_from(Attestation)) == 0


def test_cross_site_post_is_refused(client, session_factory):
    cross = {**H, "Sec-Fetch-Site": "cross-site"}
    r = client.post(
        "/api/network/allowlist", json={"host": "vps.example.net", "confirm": True}, headers=cross
    )
    assert (r.status_code, r.json()["error"]["code"]) == (403, "cross_site_blocked")
    r = client.delete("/api/network/allowlist/vps.example.net", headers=cross)
    assert r.status_code == 403
    r = client.post("/api/scans", json=BODY, headers=cross)
    assert (r.status_code, r.json()["error"]["code"]) == (403, "cross_site_blocked")
    assert client.get("/api/network/policy").json()["allowlist"] == []
    with session_factory() as s:
        assert s.scalar(select(func.count()).select_from(Scan)) == 0


def test_turning_network_off_refuses_new_checks(client, resolver):
    resolver["nas.local"] = ["192.168.1.20"]
    assert (
        client.patch("/api/settings", json={"network_enabled": False}, headers=H).status_code == 200
    )
    r = client.post("/api/scans", json=BODY, headers=H)
    assert (r.status_code, r.json()["error"]["code"]) == (403, "network_disabled")
    p = client.get("/api/network/policy").json()
    assert (p["enabled"], p["hard_off"]) == (False, False)


def test_hard_off_shows_in_the_policy(client, settings, monkeypatch):
    monkeypatch.setattr(settings, "network_off", True)
    p = client.get("/api/network/policy").json()
    assert (p["enabled"], p["hard_off"]) == (False, True)


def test_egress_paging(client, session_factory):
    net = seed_network_scan(
        session_factory, {"label": "nas.local", "target_key": "nas.local", "scope": "private"}
    )
    rows = [
        EgressRow("net_ports", "info", f"connect {i}", f"192.168.1.20:{i}") for i in range(1, 6)
    ]
    assert ScanEvents(session_factory, net).egress(rows) == 5
    page = client.get(f"/api/scans/{net}/egress?offset=2&limit=2").json()
    assert page["total"] == 5
    assert [(i["address"], i["message"]) for i in page["items"]] == [
        ("192.168.1.20:3", "connect 3"),
        ("192.168.1.20:4", "connect 4"),
    ]
    item = page["items"][0]
    assert set(item) == {"ts", "address", "phase", "level", "message"}
    assert (item["phase"], item["level"]) == ("net_ports", "info") and item["ts"].endswith("Z")
    assert client.get(f"/api/scans/{net}/egress?limit=0").status_code == 422
    assert client.get(f"/api/scans/{net}/egress?offset=-1").status_code == 422
    assert client.get("/api/scans/nope/egress").status_code == 404
    assert len(client.get(f"/api/scans/{net}/egress?limit=1000").json()["items"]) == 5


# -- more of the allow-list ---------------------------------------------------------------------


def test_allowlist_copy_and_parse_errors(client):
    add = _adder(client)
    err = add("other.example.net", False).json()["error"]
    assert (err["message"], err["hint"]) == (
        "Confirm that this server is yours",
        "Tick the box to add it",
    )
    err = add("http://vps.example.net/").json()["error"]
    assert (err["code"], err["hint"]) == (
        "invalid_target",
        "Type only the device name or IP, without http:// or a path",
    )
    r = add("localhost")
    assert (r.status_code, r.json()["error"]["hint"]) == (
        422,
        "This computer and your local network are allowed without it",
    )
    assert add("169.254.169.254").status_code == 403
    assert add("myapp.vercel.app").json()["error"]["code"] == "hosted_platform"
    assert add("vps.example.net", "yes").json()["error"]["code"] == "validation_error"
    assert (
        client.post(
            "/api/network/allowlist",
            json={"host": "a.example.net", "confirm": True, "x": 1},
            headers=H,
        ).status_code
        == 422
    )
    assert add("203.0.113.5").json() == {"allowlist": ["203.0.113.5"]}
    assert add("2001:DB8::1").json() == {"allowlist": ["2001:db8::1", "203.0.113.5"]}
    assert client.get("/api/network/policy").json()["allowlist"] == ["2001:db8::1", "203.0.113.5"]
    assert "network_allowlist" not in client.get("/api/settings").json()


def test_allowlist_is_full_at_fifty(client, session_factory):
    write_settings(
        session_factory, {"network_allowlist": [f"h{i:02}.example.net" for i in range(50)]}
    )
    r = client.post(
        "/api/network/allowlist", json={"host": "one-more.example.net", "confirm": True}, headers=H
    )
    err = r.json()["error"]
    assert (r.status_code, err["code"], err["message"], err["hint"]) == (
        409,
        "conflict",
        "The list is full (50 servers)",
        "Remove a server you no longer check",
    )
    again = client.post(
        "/api/network/allowlist", json={"host": "h07.example.net", "confirm": True}, headers=H
    )
    assert again.status_code == 200 and len(again.json()["allowlist"]) == 50


def test_delete_normalises_the_host_and_names_the_error(client):
    client.post(
        "/api/network/allowlist", json={"host": "vps.example.net", "confirm": True}, headers=H
    )
    r = client.delete("/api/network/allowlist/nope.example.net", headers=H)
    err = r.json()["error"]
    assert (r.status_code, err["code"], err["message"], err["hint"]) == (
        404,
        "not_found",
        "That server is not on the list",
        "Reload the page",
    )
    assert client.delete("/api/network/allowlist/VPS.Example.NET.", headers=H).json() == {
        "allowlist": []
    }


def test_an_allowed_public_server_can_then_be_checked(
    idle_worker, client, session_factory, resolver
):
    add = client.post(
        "/api/network/allowlist", json={"host": "203.0.113.5", "confirm": True}, headers=H
    )
    assert add.status_code == 200
    body = _body("203.0.113.5", confirmed_public=True)
    r = client.post("/api/scans", json=body, headers=H)
    assert r.status_code == 202
    sid = r.json()["scan_id"]
    assert client.get(f"/api/scans/{sid}").json()["status"] == "queued"  # never dialled (I5)
    assert client.post(f"/api/scans/{sid}/cancel", json={}, headers=H).status_code == 202
    assert client.get(f"/api/scans/{sid}").json()["status"] == "cancelled"
    assert _egress_count(session_factory, sid) == 0  # an IP literal: no lookup, no connection


# -- this computer ------------------------------------------------------------------------------


def test_self_summary(client, monkeypatch):
    from app.network import local
    from app.network.local import Interface, LocalView

    view = LocalView((Interface("en0", "192.168.1.14"),), (), "psutil")
    monkeypatch.setattr(local, "local_view", lambda settings: view)
    assert client.get("/api/network/self").json() == {
        "label": "This computer",
        "addresses": [{"ip": "192.168.1.14", "interface": "en0"}],
        "listeners": 0,
        "listeners_source": "psutil",
    }


# -- results ------------------------------------------------------------------------------------


def _finding(s, scan_id: str, n: int, evidence: dict) -> Finding:
    f = Finding(
        scan_id=scan_id,
        fingerprint=f"fp{n}",
        category="exposure",
        title=f"finding {n}",
        severity="medium",
        severity_static="medium",
        confidence="high",
        source_tool="network",
        rule_id="vibescan.net.test",
        evidence_json=json.dumps(evidence),
    )
    s.add(f)
    s.flush()
    return f


def test_results_carry_the_attestation_and_finding_ids(client, session_factory):
    target = {
        "label": "nas.local",
        "target_key": "nas.local",
        "scope": "private",
        "ip": "192.168.1.20",
    }
    net = seed_network_scan(session_factory, target, status="done")
    doc = {
        "version": 1,
        "target": {
            "mode": "host",
            "label": "nas.local",
            "host": "nas.local",
            "ip": "192.168.1.20",
            "scope": "private",
        },
        "targets": [
            {
                "ip": "192.168.1.20",
                "label": "nas.local",
                "reachable": True,
                "counts": {"open": 2, "closed": 55, "filtered": 0},
                "ports": [{"port": 22, "state": "open"}, {"port": 6379, "state": "open"}],
            }
        ],
    }
    with session_factory() as s:
        s.execute(update(Scan).where(Scan.id == net).values(network_json=json.dumps(doc)))
        s.add(
            Attestation(
                scan_id=net,
                kind="network",
                target="nas.local",
                owned=True,
                retyped=True,
                confirmed_public=False,
                text_version="net-v1",
            )
        )
        ids = [
            _finding(s, net, 1, {"ip": "192.168.1.20", "port": 6379}).id,
            _finding(s, net, 2, {"ip": "192.168.1.20", "port": 22}).id,
            _finding(s, net, 3, {"ip": "192.168.1.20", "port": 6379, "subject": "x"}).id,
            _finding(s, net, 4, {"ip": "192.168.1.99", "port": 22}).id,
            _finding(s, net, 5, {"ip": "192.168.1.20", "port": "22"}).id,
            _finding(s, net, 6, {}).id,
        ]
        s.commit()
    other = seed_network_scan(session_factory, target, status="done")
    with session_factory() as s:
        _finding(s, other, 7, {"ip": "192.168.1.20", "port": 22})
        s.commit()
    body = client.get(f"/api/scans/{net}/network").json()
    ports = body["targets"][0]["ports"]
    assert [(p["port"], p["finding_ids"]) for p in ports] == [
        (22, [ids[1]]),
        (6379, [ids[0], ids[2]]),
    ]
    att = body["attestation"]
    assert (att["text_version"], att["scope"], att["confirmed_public"]) == (
        "net-v1",
        "private",
        False,
    )
    assert att["created_at"].endswith("Z")
    assert body["version"] == 1 and body["target"]["host"] == "nas.local"


def test_results_of_a_running_scan_without_a_document(client, session_factory):
    net = seed_network_scan(
        session_factory, {"label": "x", "target_key": "x", "scope": "loopback"}, status="running"
    )
    assert client.get(f"/api/scans/{net}/network").json() == {
        "version": 1,
        "targets": [],
        "attestation": {
            "text_version": None,
            "created_at": None,
            "scope": "loopback",
            "confirmed_public": None,
        },
    }
