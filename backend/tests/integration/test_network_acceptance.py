"""Spec §15.1: the vulnerable box scanned end to end through the API, the real worker included.

`box_slots` starts `VulnerableBox` and points `VIBESCAN_NETWORK_TEST_SLOTS` at it, so a host
check of 127.0.0.1 dials only the box's slotted ports (plan decision 5). Request it **before**
`settings`/`app`/`client`.

Both `http_limited` (80) and `http_app` (8080) serve a `/login` page, and the plan order is
shuffled per scan within a family, so the rate-limit candidate would flip between them; spec
§15.1 item 2 lets the test pin it: `pinned_candidate` runs the real rule over port 80 only.
"""

import dataclasses
import json
from collections.abc import Iterator

import pytest

from app.config import get_settings
from app.network import ratelimit
from app.network.consoles import run_http
from app.network.conversations import run_services
from app.network.mapper import MapContext, map_target
from app.network.tcp_scan import new_obs, run_ports
from app.network.tls_check import run_tls
from tests.fakes.netbox import VulnerableBox
from tests.helpers import wait_for_scan
from tests.network_helpers import make_plan, no_blocked_network, transport_for

no_blocked_network = no_blocked_network  # autouse here: a guard refusal fails the test (I5)

H = {"X-VibeScan": "1"}
EXPECTED = {
    "datastore_no_auth",
    "container_api_exposed",
    "telnet_exposed",
    "ftp_plaintext",
    "smtp_no_starttls",
    "db_no_tls",
    "secret_file_exposed",
    "source_repo_exposed",
    "debug_endpoint_exposed",
    "admin_console_exposed",
    "api_docs_public",
    "graphql_explorer_public",
    "metrics_exposed",
    "tls_cert_expired",
    "tls_cert_self_signed",
    "rate_limit_present",
    "http_login_plaintext",
}
SECRETS = ("fake-jwt-secret-value", "fake-db-password")
LIMITED_PORT = 80


@pytest.fixture
def box_slots(tmp_data_dir, monkeypatch: pytest.MonkeyPatch) -> Iterator[VulnerableBox]:
    """A started VulnerableBox whose slots the settings carry; request it before `settings`."""
    with VulnerableBox() as box:
        monkeypatch.setenv("VIBESCAN_NETWORK_TEST_SLOTS", box.slots_env())
        get_settings.cache_clear()
        yield box
    get_settings.cache_clear()


@pytest.fixture(autouse=True)
def pinned_candidate(monkeypatch: pytest.MonkeyPatch) -> None:
    """The rate-limit candidate rule, applied to the `http_limited` port (80) alone."""
    real = ratelimit.pick_candidate

    def pick(plan, obs):
        only = tuple(p for p in plan.ports if p.spec.port == LIMITED_PORT)
        return real(dataclasses.replace(plan, ports=only), obs)

    monkeypatch.setattr(ratelimit, "pick_candidate", pick)


def start(client):
    body = {
        "kind": "network",
        "target": {"mode": "host", "host": "127.0.0.1"},
        "attestation": {
            "owned": True,
            "text_version": "net-v1",
            "retyped": "127.0.0.1",
            "confirmed_public": False,
        },
        "probes": {"rate_limit": True},
    }
    r = client.post("/api/scans", json=body, headers=H)
    assert r.status_code == 202, r.text
    return wait_for_scan(client, r.json()["scan_id"], timeout_s=60)


def findings(client, sid):
    return client.get(f"/api/scans/{sid}/findings?limit=500").json()["items"]


def by_rule(items, name):
    return [f for f in items if f["rule_id"] == f"vibescan.net.{name}"]


def test_the_vulnerable_box(box_slots, client):
    scan = start(client)
    assert scan["status"] == "done" and scan["progress_pct"] == 100
    items = findings(client, scan["id"])
    names = {f["rule_id"].removeprefix("vibescan.net.") for f in items}
    assert EXPECTED <= names
    for f in items:
        assert (
            f["source_tool"] == "network"
            and f["rule_id"].startswith("vibescan.net.")
            and f["file"] is None
        )
        assert (
            f["evidence"]["location"]
            and f["remediation"]
            and f["category"] in {"exposure", "protocols", "api_auth", "rate_limit"}
        )
    assert {f["severity"] for f in items if f["rule_id"].endswith("datastore_no_auth")} == {
        "low"
    }  # loopback column
    doc = client.get(f"/api/scans/{scan['id']}/network").json()
    ports = {p["port"]: p for p in doc["targets"][0]["ports"]}
    assert ports[443]["tls"]["grade"] == "F" and ports[6379]["service"] == "redis"
    assert 3306 not in ports and doc["targets"][0]["counts"]["closed"] >= 2
    assert doc["rate_limit"]["outcome"] == "limited"
    stored = json.dumps([items, doc, client.get(f"/api/scans/{scan['id']}").json()])
    assert not any(s in stored for s in SECRETS)
    egress = client.get(f"/api/scans/{scan['id']}/egress?limit=1000").json()
    assert egress["total"] == doc["egress"]["rows"] <= 400
    assert all(i["address"].startswith("127.0.0.1:") for i in egress["items"])
    assert all(svc.violations == [] for svc in box_slots.services())


async def test_private_column_view_of_the_same_observations(box_slots):
    plan = make_plan(box_slots.slots())
    obs = new_obs(plan)
    async with transport_for(plan) as t:
        for phase in (run_ports, run_services, run_http, run_tls):
            await phase(t, plan, obs)
    drafts = map_target(obs.targets["127.0.0.1"], MapContext("127.0.0.1", None, "private", False))
    severity = {}
    for d in drafts:
        severity.setdefault(d.rule_id.removeprefix("vibescan.net."), set()).add(d.severity)
    assert severity["datastore_no_auth"] == {"critical"}
    assert severity["telnet_exposed"] == {"high"}
    assert severity["secret_file_exposed"] == {"critical"}
    assert severity["container_api_exposed"] == {"critical"}
    assert all(svc.violations == [] for svc in box_slots.services())


def test_rescan_carries_and_resolves(box_slots, client):
    first = start(client)
    assert first["status"] == "done"
    (version, *_) = by_rule(findings(client, first["id"]), "version_disclosed")
    r = client.patch(f"/api/findings/{version['id']}", json={"status": "false_positive"}, headers=H)
    assert r.status_code == 200, r.text
    second = start(client)
    assert second["status"] == "done"
    again = by_subject(by_rule(findings(client, second["id"]), "version_disclosed"))
    assert again[version["evidence"]["subject"]]["status"] == "false_positive"
    (redis,) = redis_rows(findings(client, second["id"]))
    assert redis["resolved_at"] is None
    box_slots.stop(box_slots.service(6379))
    third = start(client)
    assert third["status"] == "done"
    assert redis_rows(findings(client, third["id"])) == []
    (previous,) = redis_rows(findings(client, second["id"]))
    assert previous["id"] == redis["id"] and previous["resolved_at"]


def by_subject(items):
    return {f["evidence"]["subject"]: f for f in items}


def redis_rows(items):
    return [f for f in by_rule(items, "datastore_no_auth") if f["evidence"]["port"] == 6379]
