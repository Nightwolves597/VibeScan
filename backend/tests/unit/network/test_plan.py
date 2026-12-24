import pytest

from app.netpolicy import NETWORK_CAPS
from app.network.local import Interface, LocalView
from app.network.observations import Listener
from app.network.plan import PIN_MAX_AGE_S, build_plan, parse_slots
from app.network.ports import PORT_PLAN

PROBES = {"banners": True, "http": True, "tls": True, "rate_limit": False}


def host_target(ip, *, scope, host=None, custom=()):
    key = host or ip
    return {
        "mode": "host",
        "label": key,
        "host": key,
        "target_key": key,
        "ip": ip,
        "ips": [ip],
        "scope": scope,
        "resolved_at": "2026-11-05T10:00:00Z",
        "probes": PROBES,
        "custom_ports": list(custom),
    }


def this_machine(custom=()):
    return {
        "mode": "this_machine",
        "label": "This computer",
        "host": None,
        "target_key": "this_machine",
        "ip": "127.0.0.1",
        "ips": ["127.0.0.1"],
        "scope": "loopback",
        "resolved_at": None,
        "probes": PROBES,
        "custom_ports": list(custom),
    }


def view(listeners, lan=(), source="psutil"):
    return LocalView(
        tuple(Interface(f"en{i}", ip) for i, ip in enumerate(lan)),
        tuple(Listener(ip, port, None, None, bind) for ip, port, bind in listeners),
        source,
    )


def test_pin_max_age_is_fifteen_minutes():
    assert PIN_MAX_AGE_S == 900


@pytest.mark.parametrize(
    ("raw", "slots"),
    [
        ("6379=50001,443=50002", {6379: 50001, 443: 50002}),
        ("6379=50001", {6379: 50001}),
        (None, {}),
        ("", {}),
    ],
)
def test_parse_slots(raw, slots):
    assert parse_slots(raw) == slots


def test_slots_on_a_loopback_target_plan_only_the_slotted_ports_plus_custom(settings, monkeypatch):
    monkeypatch.setattr(settings, "network_test_slots", "6379=50001")
    net = build_plan("s1", host_target("127.0.0.1", scope="loopback", custom=[40001]), settings)
    assert [(p.spec.port, p.ip, p.real_port, p.spec.custom) for p in net.ports] == [
        (6379, "127.0.0.1", 50001, False),
        (40001, "127.0.0.1", 40001, True),
    ]
    assert net.host is None and net.ips == ("127.0.0.1",) and net.caps is NETWORK_CAPS["loopback"]


def test_slots_are_ignored_for_a_private_target(settings, monkeypatch):
    monkeypatch.setattr(settings, "network_test_slots", "6379=50001")
    net = build_plan("s1", host_target("192.168.1.20", scope="private", host="nas.local"), settings)
    assert len(net.ports) == 57 and {p.spec.port for p in net.ports} == {s.port for s in PORT_PLAN}
    assert all(p.real_port == p.spec.port and p.ip == "192.168.1.20" for p in net.ports)
    assert (net.mode, net.host, net.target_key, net.label) == (
        "host",
        "nas.local",
        "nas.local",
        "nas.local",
    )
    assert net.caps is NETWORK_CAPS["private"] and net.listeners_source is None


def test_a_host_plan_carries_probes_custom_ports_and_a_seeded_order(settings):
    target = {
        **host_target("203.0.113.5", scope="public", custom=[40001, 22]),
        "probes": {**PROBES, "tls": False, "rate_limit": True},
    }
    net = build_plan("s1", target, settings)
    assert len(net.ports) == 58 and net.ports[-1].spec.port == 40001 and net.ports[-1].spec.custom
    assert (net.probes.tls, net.probes.rate_limit) == (False, True)
    assert net.caps is NETWORK_CAPS["public"] and net.scope == "public"
    again = build_plan("s1", target, settings)
    assert [p.spec.port for p in again.ports] == [p.spec.port for p in net.ports]


def test_this_computer_probes_its_listeners_by_bind(settings):
    local = view(
        [("127.0.0.1", 8000, "loopback"), ("0.0.0.0", 5000, "exposed")], lan=["192.168.1.14"]
    )
    net = build_plan("s1", this_machine(), settings, view=local)
    assert sorted((p.real_port, p.ip, p.bind) for p in net.ports) == [
        (5000, "192.168.1.14", "exposed"),
        (8000, "127.0.0.1", "loopback"),
    ]
    assert (net.mode, net.target_key, net.host, net.scope) == (
        "this_machine",
        "this_machine",
        None,
        "loopback",
    )
    assert net.listeners_source == "psutil" and net.caps is NETWORK_CAPS["loopback"]
    assert net.ips == ("127.0.0.1", "192.168.1.14")


def test_this_computer_without_lan_probes_exposed_listeners_on_loopback(settings):
    local = view([("127.0.0.1", 8000, "loopback"), ("0.0.0.0", 5000, "exposed")], source="netstat")
    net = build_plan("s1", this_machine(), settings, view=local)
    assert sorted((p.real_port, p.ip, p.bind) for p in net.ports) == [
        (5000, "127.0.0.1", "exposed"),
        (8000, "127.0.0.1", "loopback"),
    ]
    assert net.listeners_source == "netstat" and net.ips == ("127.0.0.1",)


def test_this_computer_orders_plan_ports_first_then_the_rest_by_number_at_most_sixty(settings):
    ports = [40000 + i for i in range(70)] + [6379, 22]  # 6379 and 22 are plan ports
    local = view([("127.0.0.1", p, "loopback") for p in ports])
    net = build_plan("s1", this_machine(), settings, view=local)
    got = [p.real_port for p in net.ports]
    assert len(got) == 60 and set(got[:2]) == {6379, 22}
    assert got[2:] == sorted(got[2:]) == [40000 + i for i in range(58)]
    assert all(not p.spec.custom for p in net.ports[:2]) and net.ports[2].spec.service == "unknown"


def test_this_computer_without_a_listener_source_falls_back_to_the_plan(settings, monkeypatch):
    monkeypatch.setattr(settings, "network_test_slots", "6379=50001")  # ignored for this computer
    net = build_plan(
        "s1", this_machine(), settings, view=view([], lan=["192.168.1.14"], source=None)
    )
    assert len(net.ports) == 57 and {p.ip for p in net.ports} == {"127.0.0.1"}
    assert all(p.real_port == p.spec.port for p in net.ports) and net.listeners_source is None


def test_build_plan_reads_the_caps_at_call_time(settings, monkeypatch):
    lowered = NETWORK_CAPS["private"].__class__(8, 0.0, 1.5, 1, 5, 5, 1, 2)
    monkeypatch.setitem(NETWORK_CAPS, "private", lowered)
    net = build_plan("s1", host_target("10.0.0.5", scope="private"), settings)
    assert net.caps is lowered


def test_this_computer_adds_custom_ports_that_are_not_listeners_on_loopback(settings):
    local = view([("0.0.0.0", 40001, "exposed")], lan=["192.168.1.14"])
    net = build_plan("s1", this_machine(custom=[40001, 40002]), settings, view=local)
    assert [(p.real_port, p.ip, p.bind, p.spec.custom) for p in net.ports] == [
        (40001, "192.168.1.14", "exposed", True),
        (40002, "127.0.0.1", None, True),
    ]


def test_a_host_plan_keeps_the_typed_name_only_for_names(settings):
    named = build_plan("s1", host_target("10.0.0.5", scope="private", host="nas.lan"), settings)
    literal = build_plan("s1", host_target("10.0.0.5", scope="private"), settings)
    assert (named.host, literal.host) == ("nas.lan", None)
