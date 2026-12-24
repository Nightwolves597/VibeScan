from collections import namedtuple
from pathlib import Path

import psutil
import pytest

from app.network import local

Addr = namedtuple("Addr", "ip port")
Conn = namedtuple("Conn", "laddr status pid")
Snic = namedtuple("Snic", "family address netmask broadcast ptp")
Stat = namedtuple("Stat", "isup duplex speed mtu flags")
SAMPLE = Path(__file__).resolve().parent / "fixtures" / "netstat_macos.txt"


@pytest.fixture
def fake_os(monkeypatch):
    conns = [
        Conn(Addr("127.0.0.1", 8000), "LISTEN", 10),
        Conn(Addr("0.0.0.0", 5000), "LISTEN", 11),
        Conn(Addr("::", 5000), "LISTEN", 11),
        Conn(Addr("::1", 11434), "LISTEN", 12),
        Conn(Addr("192.168.1.14", 52144), "ESTABLISHED", 13),
    ]
    addrs = {
        "en0": [Snic(2, "192.168.1.14", None, None, None), Snic(30, "fe80::1", None, None, None)],
        "vEthernet (WSL)": [Snic(2, "172.20.0.1", None, None, None)],
        "lo0": [Snic(2, "127.0.0.1", None, None, None)],
        "en7": [Snic(2, "10.0.0.9", None, None, None)],
    }
    stats = {
        "en0": Stat(True, 0, 0, 1500, ""),
        "vEthernet (WSL)": Stat(True, 0, 0, 1500, ""),
        "lo0": Stat(True, 0, 0, 16384, ""),
        "en7": Stat(False, 0, 0, 1500, ""),
    }
    monkeypatch.setattr(local, "NET_CONNECTIONS", lambda kind: conns)
    monkeypatch.setattr(local, "NET_IF_ADDRS", lambda: addrs)
    monkeypatch.setattr(local, "NET_IF_STATS", lambda: stats)
    monkeypatch.setattr(local, "PROCESS_NAME", {10: "python", 11: "node", 12: "ollama"}.get)
    monkeypatch.setattr(local, "VISIBLE_LISTENERS", lambda: [])
    return conns


def test_listeners_binds_own_labels_and_lan_addresses(fake_os, settings):
    view = local.local_view(settings)
    assert [(i.name, i.ip) for i in view.lan] == [("en0", "192.168.1.14")]
    got = {(lis.port, lis.bind, lis.process, lis.own) for lis in view.listeners}
    assert got == {
        (8000, "loopback", "python", "VibeScan"),
        (5000, "exposed", "node", None),
        (11434, "loopback", "ollama", "Ollama (VibeScan's local AI)"),
    }
    assert view.listeners_source == "psutil"
    assert local.self_summary(view) == {
        "label": "This computer",
        "listeners": 3,
        "listeners_source": "psutil",
        "addresses": [{"ip": "192.168.1.14", "interface": "en0"}],
    }


def test_access_denied_falls_back_to_netstat(fake_os, monkeypatch, settings):
    def denied(kind):
        raise psutil.AccessDenied()

    monkeypatch.setattr(local, "NET_CONNECTIONS", denied)
    monkeypatch.setattr(local, "NETSTAT", lambda: SAMPLE.read_text("utf-8"))
    view = local.local_view(settings)
    assert view.listeners_source == "netstat"
    assert {(lis.ip, lis.port, lis.bind) for lis in view.listeners} == {
        ("127.0.0.1", 8000, "loopback"),
        ("::", 5000, "exposed"),
        ("::1", 11434, "loopback"),
    }


def test_no_listener_source_at_all(fake_os, monkeypatch, settings):
    monkeypatch.setattr(
        local, "NET_CONNECTIONS", lambda kind: (_ for _ in ()).throw(psutil.AccessDenied())
    )
    monkeypatch.setattr(local, "NETSTAT", lambda: (_ for _ in ()).throw(OSError("no netstat")))
    view = local.local_view(settings)
    assert (view.listeners, view.listeners_source) == ((), None)


def test_exposed_row_wins_a_port_and_process_errors_give_none(fake_os, monkeypatch, settings):
    fake_os[:] = [
        Conn(Addr("127.0.0.1", 3000), "LISTEN", 20),
        Conn(Addr("::", 3000), "LISTEN", 21),
        Conn(Addr("::ffff:127.0.0.1", 4000), "LISTEN", 0),
        Conn(Addr("0.0.0.0", 53), "NONE", 22),
    ]

    def name(pid):
        raise psutil.AccessDenied() if pid == 21 else psutil.NoSuchProcess(pid)

    monkeypatch.setattr(local, "PROCESS_NAME", name)
    view = local.local_view(settings)
    assert [(lis.ip, lis.port, lis.pid, lis.process, lis.bind) for lis in view.listeners] == [
        ("::", 3000, 21, None, "exposed"),
        ("::ffff:127.0.0.1", 4000, None, None, "loopback"),
    ]


@pytest.mark.parametrize(
    "netstat",
    [
        lambda: (_ for _ in ()).throw(local.subprocess.TimeoutExpired("netstat", 10)),
        lambda: "",
        lambda: " \n",
    ],
)
def test_netstat_timeout_or_empty_means_no_source(fake_os, monkeypatch, settings, netstat):
    monkeypatch.setattr(
        local, "NET_CONNECTIONS", lambda kind: (_ for _ in ()).throw(psutil.AccessDenied())
    )
    monkeypatch.setattr(local, "NETSTAT", netstat)
    assert local.local_view(settings).listeners_source is None


def test_parse_netstat_skips_non_listen_rows_and_scoped_addresses():
    text = SAMPLE.read_text("utf-8") + (
        "tcp6       0      0  fe80::1%lo0.631        *.*                    LISTEN\n"
        "tcp4       0      0  *.notaport             *.*                    LISTEN\n"
        "udp4       0      0  *.5353                 *.*                    \n"
    )
    assert local.parse_netstat(text) == [
        ("127.0.0.1", 8000),
        ("::", 5000),
        ("::1", 11434),
        ("fe80::1", 631),
    ]


def test_lan_lists_ipv4_before_ipv6_and_stops_at_max_lan(fake_os, monkeypatch, settings):
    addrs = {
        "en0": [
            Snic(30, "2001:db8::5", None, None, None),
            Snic(2, "192.168.1.14", None, None, None),
            Snic(18, "aa:bb:cc:dd:ee:ff", None, None, None),
            Snic(2, "169.254.3.3", None, None, None),
        ],
        "Wi-Fi": [Snic(2, f"10.0.0.{n}", None, None, None) for n in range(1, 5)],
        "docker0": [Snic(2, "172.17.0.1", None, None, None)],
    }
    stats = {name: Stat(True, 0, 0, 1500, "") for name in addrs}
    monkeypatch.setattr(local, "NET_IF_ADDRS", lambda: addrs)
    monkeypatch.setattr(local, "NET_IF_STATS", lambda: stats)
    assert [(i.name, i.ip) for i in local.local_view(settings).lan] == [
        ("en0", "192.168.1.14"),
        ("Wi-Fi", "10.0.0.1"),
        ("Wi-Fi", "10.0.0.2"),
        ("Wi-Fi", "10.0.0.3"),
    ]
    monkeypatch.setattr(local, "MAX_LAN", 9)
    assert local.local_view(settings).lan[-1] == local.Interface("en0", "2001:db8::5")


def test_own_label_uses_the_ollama_urls_port_or_its_scheme_default(settings):
    assert local.own_label(settings.port, settings) == "VibeScan"
    assert local.own_label(1234, settings) is None
    assert local.own_label(80, settings.model_copy(update={"ollama_url": "http://127.0.0.1"})) == (
        "Ollama (VibeScan's local AI)"
    )


def test_access_denied_adds_the_listeners_of_processes_this_user_may_inspect(
    fake_os, monkeypatch, settings
):
    # Found by the M5-B14 smoke run on the dev Mac: `net_connections` is refused and
    # `netstat -an -p tcp` printed nothing, so VibeScan's own port went unlisted. The processes
    # this user may inspect (VibeScan itself always) still give their listeners, with names.
    monkeypatch.setattr(
        local, "NET_CONNECTIONS", lambda kind: (_ for _ in ()).throw(psutil.AccessDenied())
    )
    monkeypatch.setattr(local, "NETSTAT", lambda: "")
    monkeypatch.setattr(
        local, "VISIBLE_LISTENERS", lambda: [("127.0.0.1", 8000, 10), ("0.0.0.0", 5000, 11)]
    )
    view = local.local_view(settings)
    assert view.listeners_source == "psutil"
    assert {(lis.port, lis.bind, lis.process, lis.own) for lis in view.listeners} == {
        (8000, "loopback", "python", "VibeScan"),
        (5000, "exposed", "node", None),
    }
    monkeypatch.setattr(local, "NETSTAT", lambda: SAMPLE.read_text("utf-8"))
    view = local.local_view(settings)
    assert view.listeners_source == "netstat"
    assert {(lis.port, lis.bind, lis.process) for lis in view.listeners} == {
        (8000, "loopback", "python"),
        (5000, "exposed", "node"),  # netstat's `::` row wins the bind, the process name stays
        (11434, "loopback", None),
    }


def test_visible_listeners_skip_processes_that_refuse_or_vanish(monkeypatch):
    class Proc:
        def __init__(self, pid, conns=None, error=None):
            self.pid, self._conns, self._error = pid, conns or [], error

        def net_connections(self, kind):
            assert kind == "inet"
            if self._error is not None:
                raise self._error
            return self._conns

    procs = [
        Proc(1, error=psutil.AccessDenied()),
        Proc(2, error=psutil.NoSuchProcess(2)),
        Proc(3, error=psutil.ZombieProcess(3)),
        Proc(4, [Conn(Addr("127.0.0.1", 8000), "LISTEN", 4), Conn(Addr("::1", 1), "NONE", 4)]),
        Proc(5, [Conn(Addr("not-an-ip", 9), "LISTEN", 5)]),
    ]
    monkeypatch.setattr(local, "PROCESS_ITER", lambda: iter(procs))
    assert local._visible_rows() == [("127.0.0.1", 8000, 4)]
