# ruff: noqa: F811  (the fake_dns fixture imported from tests.fakes.dns_server is a parameter)
"""The `email` scan kind end to end: real app, real runner, FakeDns for live mode (M6-B11).

Live lookups go only to FakeDns on 127.0.0.1 (`VIBESCAN_DNS_RESOLVER_FOR_TESTS`), under the
shared no-real-network guard (R100) the autouse `no_real_network` fixture installs.
"""

import json
import threading
import time
from types import SimpleNamespace

import pytest
from sqlalchemy import func, select

from app.config import get_settings
from app.db.models import Attestation, Finding, Scan, ScanEvent, utcnow
from app.db.settings_store import write_settings
from app.email import job as job_module
from app.email.job import LIVE_OFF_TEXT, done_message, run_email_scan
from app.email.kind import LIVE_HARD_OFF
from app.email.selectors import COMMON_SELECTORS
from app.jobs import hooks, kinds
from app.jobs import runner as runner_module
from app.jobs.cancel import CancelToken
from app.jobs.hooks import JobContext
from app.jobs.runner import JobRunner
from tests.fakes.dns_server import FakeDns, answer, delay, fake_dns  # noqa: F401
from tests.helpers import make_zip, wait_for_scan
from tests.seed import seed_finding, seed_scan

ATT = {"owned": True, "text_version": "email-v1"}
HEADERS = (
    "From: Shop <news@shop.dev>\n"
    "Return-Path: <bounce@shop.dev>\n"
    "DKIM-Signature: v=1; a=rsa-sha256; d=shop.dev; s=s9; h=from:subject; bh=abc=; b=xyz\n"
    "Authentication-Results: mx.example; dkim=pass header.d=shop.dev;"
    " spf=pass smtp.mailfrom=shop.dev; dmarc=pass header.from=shop.dev\n"
)
ZONE_PASTE = (
    'shop.dev. 300 IN TXT "v=spf1 -all"\n'
    '_dmarc.shop.dev. 300 IN TXT "v=DMARC1; p=reject; rua=mailto:d@shop.dev"\n'
    's1._domainkey.shop.dev. 300 IN TXT "v=DKIM1; k=rsa; p=MIIBIjAN"\n'
)


def start(client, *, domains=("shop.dev",), mode="pasted", pasted="v=spf1 +all", **target):
    body = {
        "kind": "email",
        "target": {"domains": list(domains), "mode": mode, "pasted": pasted, **target},
        "attestation": ATT,
    }
    return client.post("/api/scans", json=body)


def findings_of(client, scan_id: str) -> list[dict]:
    return client.get(f"/api/scans/{scan_id}/findings").json()["items"]


def allow_live(client, on: bool = True) -> None:
    assert client.patch("/api/settings", json={"allow_dns_live": on}).status_code == 200


def wait_until(predicate, timeout_s: float = 10.0) -> None:
    deadline = time.monotonic() + timeout_s
    while not predicate():
        if time.monotonic() > deadline:
            raise AssertionError("condition not reached in time")
        time.sleep(0.02)


def counts_for(session_factory, scan_id: str) -> tuple[int, int, int, int]:
    with session_factory() as s:
        return tuple(
            s.scalar(select(func.count()).select_from(model).where(model.scan_id == scan_id))
            for model in (Finding, ScanEvent, Attestation)
        ) + (s.scalar(select(func.count()).select_from(Scan).where(Scan.id == scan_id)),)


@pytest.fixture
def slow_code(monkeypatch):
    """A code scan that holds the worker until `release` is set (request it before `client`)."""
    state = SimpleNamespace(release=threading.Event(), started=threading.Event())

    def fake_run_scan(scan_id, session_factory, settings, cancel):
        with session_factory() as s:
            s.get(Scan, scan_id).status = "running"
            s.commit()
        state.started.set()
        while not state.release.wait(0.05) and not cancel.is_set():
            pass
        with session_factory() as s:
            scan = s.get(Scan, scan_id)
            scan.status, scan.phase, scan.progress_pct = "done", "done", 100
            scan.summary_json = json.dumps(
                {"total": 0, "grade": "A", "coverage": {"injection": "ran"}}
            )
            scan.finished_at = utcnow()
            s.commit()

    monkeypatch.setattr(runner_module, "run_scan", fake_run_scan)
    yield state
    state.release.set()


def start_code(client, tmp_path) -> str:
    archive = make_zip(tmp_path, {"app.py": b"print(1)\n"})
    r = client.post(
        "/api/uploads", files={"file": ("p.zip", archive.read_bytes(), "application/zip")}
    )
    assert r.status_code == 201, r.text
    r = client.post("/api/scans", json={"upload_id": r.json()["upload_id"], "mode": "full"})
    assert r.status_code == 202, r.text
    return r.json()["scan_id"]


# --- the brief's three named tests ---------------------------------------------------------------


def test_a_pasted_plus_all_is_one_critical_finding(client):
    r = start(client)
    assert r.status_code == 202
    scan = wait_for_scan(client, r.json()["scan_id"])
    assert (scan["status"], scan["kind"], scan["mode"], scan["display_name"]) == (
        "done",
        "email",
        "email",
        "Email · shop.dev",
    )
    assert scan["coverage"] == {"email_auth": "partial"}
    assert scan["summary"]["coverage_reasons"] == {"email_auth": "records_not_provided"}
    assert (scan["summary"]["incomplete"], scan["summary"]["risk"], scan["summary"]["grade"]) == (
        False,
        10.0,
        "B",
    )  # R102
    assert scan["email"]["mode"] == "pasted"
    assert scan["email"]["domains"][0]["not_checked"] == [
        "dmarc",
        "dkim",
        "mx",
        "mta_sts",
        "tls_rpt",
        "bimi",
    ]
    items = findings_of(client, scan["id"])
    assert [(f["rule_id"], f["severity"], f["source_tool"], f["file"]) for f in items] == [
        ("vibescan.email.spf.all_pass", "critical", "email", None)
    ]
    assert scan["email"]["domains"][0]["records"][0]["finding_ids"] == [items[0]["id"]]
    assert items[0]["remediation"].startswith("The SPF record of shop.dev ends in +all")
    assert scan["events"][-1]["message"] == "Checked 1 domain: 1 critical"


def test_live_with_the_opt_in_off_is_refused_and_sends_nothing(fake_dns, client):
    r = start(client, mode="live", pasted=None)
    assert r.status_code == 403 and r.json()["error"]["code"] == "dns_live_disabled"
    assert fake_dns.seen == []


def test_live_check_against_the_fake_resolver(fake_dns, client):
    fake_dns.zone.update(
        {
            ("shop.dev", "TXT"): answer("v=spf1 -all"),
            ("_dmarc.shop.dev", "TXT"): answer("v=DMARC1; p=none; rua=mailto:d@shop.dev"),
        }
    )
    allow_live(client)
    scan = wait_for_scan(client, start(client, mode="live", pasted=None).json()["scan_id"])
    assert scan["status"] == "done" and scan["email"]["dns"]["queries"] == len(fake_dns.seen)
    egress = [e for e in scan["events"] if e["type"] == "egress"]
    assert egress and all(e["phase"] == "dns" for e in egress)
    diag = client.get(f"/api/scans/{scan['id']}/diagnostics").json()["extra"]["dns"]
    assert diag["resolvers"] == [fake_dns.address] and len(diag["queries"]) == len(fake_dns.seen)
    rules = {f["rule_id"] for f in findings_of(client, scan["id"])}
    assert {"vibescan.email.dmarc.p_none", "vibescan.email.dkim.none_found"} <= rules
    plain = [e["message"] for e in scan["events"] if e["type"] is None]
    assert f"Looking up DNS records for shop.dev via {fake_dns.address}" in plain
    assert scan["email"]["mode"] == "live" and scan["summary"]["grade"] is not None


# --- request refusals ------------------------------------------------------------------------------


def test_attestation_missing_or_unticked(client, session_factory):
    body = {"kind": "email", "target": {"domains": ["shop.dev"], "mode": "pasted", "pasted": "x"}}
    for attestation in (None, {"owned": False, "text_version": "email-v1"}):
        sent = body if attestation is None else {**body, "attestation": attestation}
        r = client.post("/api/scans", json=sent)
        assert r.status_code == 422 and r.json()["error"]["code"] == "attestation_required"
    with session_factory() as s:
        assert s.scalar(select(func.count()).select_from(Scan)) == 0


def test_a_private_name_live_is_not_allowed(client):
    allow_live(client)
    r = start(client, domains=("example.local",), mode="live", pasted=None)
    assert r.status_code == 422
    error = r.json()["error"]
    assert error["code"] == "domain_not_allowed"
    assert error["message"] == "example.local is a private name, so it cannot be looked up"


def test_two_domains_with_bare_values_are_unattributed(client):
    r = start(client, domains=("a.dev", "b.dev"), pasted="v=spf1 -all")
    assert r.status_code == 422 and r.json()["error"]["code"] == "paste_unattributed"


# --- cancel, failure, restart ----------------------------------------------------------------------


def test_a_queued_email_scan_cancels_at_once(slow_code, client, session_factory, tmp_path):
    code = start_code(client, tmp_path)
    assert slow_code.started.wait(10)
    email = start(client).json()["scan_id"]
    assert client.get(f"/api/scans/{email}").json()["status"] == "queued"
    assert client.post(f"/api/scans/{email}/cancel", json={}).status_code == 202
    assert client.get(f"/api/scans/{email}").json()["status"] == "cancelled"
    slow_code.release.set()
    assert wait_for_scan(client, code)["status"] == "done"
    runner = client.app.state.runner
    wait_until(lambda: not runner.is_active(email))
    after = client.get(f"/api/scans/{email}").json()
    assert after["status"] == "cancelled" and findings_of(client, email) == []
    assert [e["message"] for e in after["events"]] == ["Cancelled by user"]


def test_cancel_during_live_lookups(fake_dns, client, session_factory):
    fake_dns.zone[("shop.dev", "TXT")] = delay(5, answer("v=spf1 +all"))
    allow_live(client)
    scan_id = start(client, mode="live", pasted=None).json()["scan_id"]
    wait_until(lambda: client.get(f"/api/scans/{scan_id}").json()["status"] == "running")
    wait_until(lambda: any(seen.name == "shop.dev" for seen in fake_dns.seen))
    asked = time.monotonic()
    assert client.post(f"/api/scans/{scan_id}/cancel", json={}).status_code == 202
    scan = wait_for_scan(client, scan_id)
    assert time.monotonic() - asked < 2.0
    assert scan["status"] == "cancelled" and findings_of(client, scan_id) == []
    assert "Cancelled by user" in [e["message"] for e in scan["events"]]
    assert counts_for(session_factory, scan_id)[0] == 0


def test_the_opt_in_turned_off_before_the_job_starts_fails_the_scan(
    fake_dns, slow_code, client, tmp_path
):
    allow_live(client)
    code = start_code(client, tmp_path)
    assert slow_code.started.wait(10)
    r = start(client, mode="live", pasted=None)
    assert r.status_code == 202
    allow_live(client, False)
    slow_code.release.set()
    wait_for_scan(client, code)
    scan = wait_for_scan(client, r.json()["scan_id"])
    assert scan["status"] == "failed" and scan["error"] == LIVE_OFF_TEXT
    assert scan["events"][-1]["message"] == (
        "Live DNS lookups are turned off. "
        "Turn on Allow live DNS lookups in Settings, or paste the records instead"
    )
    assert scan["events"][-1]["level"] == "error"
    assert fake_dns.seen == []


def test_delete_removes_findings_events_and_the_attestation(client, session_factory):
    scan = wait_for_scan(client, start(client).json()["scan_id"])
    found, events, attested, rows = counts_for(session_factory, scan["id"])
    assert (found, attested, rows) == (1, 1, 1) and events > 0
    assert client.delete(f"/api/scans/{scan['id']}").status_code == 204
    assert counts_for(session_factory, scan["id"]) == (0, 0, 0, 0)


def test_email_scans_do_not_move_dashboard_numbers(client):
    overview = client.get("/api/stats/overview").json()
    projects = client.get("/api/projects").json()
    scan = wait_for_scan(client, start(client).json()["scan_id"])
    assert scan["summary"]["by_severity"]["critical"] == 1
    assert client.get("/api/stats/overview").json() == overview
    assert client.get("/api/projects").json() == projects


def test_triage_carries_over_between_checks_of_the_same_domain(client, session_factory):
    first = wait_for_scan(client, start(client).json()["scan_id"])
    fid = findings_of(client, first["id"])[0]["id"]
    r = client.patch(f"/api/findings/{fid}", json={"status": "accepted_risk"})
    assert r.status_code == 200
    with session_factory() as s:
        old = s.get(Finding, fid)
        fingerprint, changed_at = old.fingerprint, old.status_changed_at
    # A later done code scan naming the domain, holding a false_positive row with the same
    # fingerprint: carry-over reads only email scans, so this row is never read or written.
    code_scan = seed_scan(
        session_factory, None, kind="code", target={"domains": ["shop.dev"]}, created_at=utcnow()
    )
    code_fid = seed_finding(
        session_factory,
        code_scan,
        fingerprint=fingerprint,
        status="false_positive",
        source_tool="email",
        rule_id="vibescan.email.spf.all_pass",
        status_changed_at=utcnow(),
    )
    with session_factory() as s:
        code_changed = s.get(Finding, code_fid).status_changed_at

    second = wait_for_scan(client, start(client).json()["scan_id"])
    items = findings_of(client, second["id"])
    assert [(f["rule_id"], f["status"]) for f in items] == [
        ("vibescan.email.spf.all_pass", "accepted_risk")
    ]
    with session_factory() as s:
        assert s.get(Finding, items[0]["id"]).status_changed_at == changed_at  # R46
        code_row = s.get(Finding, code_fid)
        assert (code_row.status, code_row.status_changed_at) == ("false_positive", code_changed)


def test_ai_rerun_is_unsupported(client):
    scan = wait_for_scan(client, start(client).json()["scan_id"])
    r = client.post(f"/api/scans/{scan['id']}/ai-rerun", json={})
    assert r.status_code == 422 and r.json()["error"]["code"] == "unsupported_mode"


def test_restart_fails_a_running_email_scan(client, session_factory, settings):
    scan_id = seed_scan(
        session_factory, None, kind="email", status="running", target={"domains": ["shop.dev"]}
    )
    assert JobRunner(session_factory, settings).mark_interrupted() >= 1
    with session_factory() as s:
        assert s.get(Scan, scan_id).status == "failed"


def test_the_plugin_registers_the_kind_and_the_step(client):
    assert kinds.scan_kind("email").job_kind == "email_scan"
    assert hooks.owns_scan("email_scan")
    assert "email_domains" in hooks.post_inventory_steps()


def test_a_crashing_job_is_failed_by_the_runner(client, monkeypatch):
    def boom(*args, **kwargs):
        raise RuntimeError("boom")

    monkeypatch.setattr(job_module, "evaluate_domain", boom)
    scan = wait_for_scan(client, start(client).json()["scan_id"])
    assert scan["status"] == "failed" and scan["error"] == "The scan stopped unexpectedly."
    assert findings_of(client, scan["id"]) == []


def spy_phases(monkeypatch, session_factory) -> list[tuple[str, str]]:
    """Record the stored `scans.phase` when the evaluate and summary steps start."""
    seen: list[tuple[str, str]] = []

    def stored(key: str) -> str:
        with session_factory() as s:
            return s.get(Scan, key).phase

    def spy(step: str, real, key_at: int):
        def wrapper(*args, **kwargs):
            seen.append((step, stored(args[key_at])))
            return real(*args, **kwargs)

        return wrapper

    monkeypatch.setattr(
        job_module, "_evaluate_phase", spy("evaluate", job_module._evaluate_phase, 1)
    )
    monkeypatch.setattr(job_module, "_summarise", spy("summary", job_module._summarise, 1))
    return seen


def test_pasted_mode_enters_the_evaluate_and_summary_phases(client, session_factory, monkeypatch):
    seen = spy_phases(monkeypatch, session_factory)
    scan = wait_for_scan(client, start(client).json()["scan_id"])
    assert scan["status"] == "done"
    assert seen == [("evaluate", "evaluate"), ("summary", "summary")]


def test_live_mode_enters_the_evaluate_phase_even_after_the_dns_band_ends(
    fake_dns, client, session_factory, monkeypatch
):
    fake_dns.zone.update({("shop.dev", "TXT"): answer("v=spf1 -all")})
    real_live = job_module._live_phase

    async def dns_band_at_its_end(key, ctx, events, *args, **kwargs):
        found = await real_live(key, ctx, events, *args, **kwargs)
        events.progress(job_module.BANDS["dns"][1], force=True)  # the last band.at(1.0) landed
        return found

    monkeypatch.setattr(job_module, "_live_phase", dns_band_at_its_end)
    seen = spy_phases(monkeypatch, session_factory)
    allow_live(client)
    scan = wait_for_scan(client, start(client, mode="live", pasted=None).json()["scan_id"])
    assert scan["status"] == "done"
    assert seen == [("evaluate", "evaluate"), ("summary", "summary")]


# --- what is read and graded -----------------------------------------------------------------------


def test_a_paste_with_only_headers_stays_ungraded(client):
    scan = wait_for_scan(client, start(client, pasted=HEADERS).json()["scan_id"])
    assert scan["status"] == "done"
    assert scan["summary"]["incomplete"] is True and scan["summary"]["grade"] is None  # R102


def test_header_selectors_feed_live_mode(fake_dns, client):
    allow_live(client)
    scan = wait_for_scan(client, start(client, mode="live", pasted=HEADERS).json()["scan_id"])
    assert scan["status"] == "done"
    names = [seen.name for seen in fake_dns.seen if seen.rtype == "TXT"]
    s9 = names.index("s9._domainkey.shop.dev")
    common = [names.index(f"{sel}._domainkey.shop.dev") for sel in COMMON_SELECTORS[:3]]
    assert s9 < min(common)
    plain = [e["message"] for e in scan["events"] if e["type"] is None]
    assert not any("records in it were ignored" in m for m in plain)


def test_live_mode_reads_only_the_headers_of_a_paste(fake_dns, client):
    allow_live(client)
    pasted = HEADERS + "\n" + ZONE_PASTE
    scan = wait_for_scan(client, start(client, mode="live", pasted=pasted).json()["scan_id"])
    assert scan["status"] == "done"
    plain = [(e["level"], e["message"]) for e in scan["events"] if e["type"] is None]
    assert (
        "warn",
        "Live mode reads only message headers from the pasted text; the records in it were ignored",
    ) in plain
    spf = scan["email"]["domains"][0]["records"][0]
    assert (spf["type"], spf["source"], spf["state"]) == ("spf", "live", "missing")


def test_pasted_mode_says_what_was_read(client):
    scan = wait_for_scan(client, start(client, pasted=ZONE_PASTE).json()["scan_id"])
    plain = [e["message"] for e in scan["events"] if e["type"] is None]
    assert "Reading the pasted records: found SPF, DMARC and 1 DKIM selector for shop.dev" in plain
    assert "Not pasted: MX, MTA-STS, TLS-RPT, BIMI" in plain
    assert [e["phase"] for e in scan["events"] if e["type"] is None][-1] == "done"
    assert len(plain) <= 30


def test_done_message_names_the_severities_found():
    assert done_message(1, {"critical": 0, "high": 0}) == "Checked 1 domain: no issues"
    assert (
        done_message(2, {"info": 1, "high": 2, "critical": 1, "low": 0})
        == "Checked 2 domains: 1 critical, 2 high, 1 info"
    )


@pytest.fixture
def hard_off(tmp_data_dir, monkeypatch):
    """VIBESCAN_NETWORK_OFF=1 for this test's Settings. Request it before `client`."""
    monkeypatch.setenv("VIBESCAN_NETWORK_OFF", "1")
    get_settings.cache_clear()
    yield
    get_settings.cache_clear()


def test_the_hard_off_refuses_live_and_status_says_no(hard_off, fake_dns, client):  # R106
    allow_live(client)
    r = start(client, mode="live", pasted=None)
    assert r.status_code == 403 and r.json()["error"]["code"] == "dns_live_disabled"
    assert client.get("/api/email/status").json()["live_allowed"] is False
    pasted = start(client)
    assert pasted.status_code == 202
    assert wait_for_scan(client, pasted.json()["scan_id"])["status"] == "done"
    assert fake_dns.seen == []


async def test_a_live_scan_started_under_the_hard_off_sends_nothing(
    fake_dns, settings, session_factory
):  # R106: the job's live setup checks the hard off too
    write_settings(session_factory, {"allow_dns_live": True})
    sid = seed_scan(
        session_factory,
        None,
        kind="email",
        status="queued",
        grade=None,
        target={"label": "Email · shop.dev", "domains": ["shop.dev"], "mode": "live"},
    )
    off = settings.model_copy(update={"network_off": True})
    await run_email_scan(sid, JobContext("email_scan", sid, session_factory, off, CancelToken()))
    with session_factory() as s:
        scan = s.get(Scan, sid)
        assert (scan.status, scan.error_text) == ("failed", LIVE_HARD_OFF[0])
    assert fake_dns.seen == []
