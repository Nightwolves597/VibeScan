"""POST /api/scans kind dispatch and the non-code scan rows it creates (contract R59-R63, R86)."""

import asyncio
import json
import sys
import time
import types

import pytest
from pydantic import BaseModel, ConfigDict
from sqlalchemy import func, select, text, update

from app.db.models import Attestation, Scan, ScanEvent, utcnow
from app.errors import ApiError
from app.jobs import hooks, kinds
from app.jobs.events import EgressRow, ScanEvents
from app.jobs.kinds import CreateContext, ScanPlan
from tests.helpers import make_zip, wait_for_scan
from tests.seed import seed_scan
from tests.unit.test_kinds import PLAN

BODY = {
    "kind": "email",
    "target": {"domains": ["shop.dev"]},
    "attestation": {"owned": True, "text_version": "email-v1"},
}
LABEL = "Email · shop.dev"
DICT_OR_OBJECT = "Input should be a valid dictionary or object to extract fields from"


def validate(ctx, body):
    return PLAN


async def job(key, ctx):
    """A job that does nothing."""


def _public_target(target):
    return {**target, "pasted": target["pasted"][:2048]}


def _start(ctx, key: str) -> bool:
    """The R86 conditional start: False when the row is no longer queued (cancelled, deleted)."""
    with ctx.session_factory() as s:
        started = s.execute(
            text(
                "UPDATE scans SET status='running', phase='parse' WHERE id=:key AND status='queued'"
            ),
            {"key": key},
        )
        s.commit()
        return bool(started.rowcount)


def _finish(ctx, key: str) -> None:
    with ctx.session_factory() as s:
        s.get(Scan, key).summary_json = '{"email": {"mode": "pasted"}, "grade": "B", "total": 0}'
        s.commit()
    ScanEvents(ctx.session_factory, key).done("Checked 1 domain")


async def email_job(key, ctx):
    if not _start(ctx, key):
        return
    _finish(ctx, key)


def register(validate_payload=validate, start_job=email_job):
    return kinds.register_scan_kind(
        "email",
        validate_payload=validate_payload,
        start_job=start_job,
        result_shape=lambda s: s.get("email"),
        public_target=_public_target,
    )


@pytest.fixture
def lane_free_client(client):
    """The client with every scan kind a lane's plugin registered at start-up cleared (R90)."""
    kinds.clear_scan_kinds()
    return client


@pytest.fixture
def fake_lane_plugin(monkeypatch):
    module = types.ModuleType("vs_pl2_plugin")

    def register():
        kinds.register_scan_kind(
            "network", validate_payload=validate, start_job=job, result_shape=dict
        )

    module.register = register
    monkeypatch.setitem(sys.modules, "vs_pl2_plugin", module)
    monkeypatch.setattr(hooks, "PLUGIN_MODULES", ("vs_pl2_plugin",))


@pytest.fixture
def email_kind(lane_free_client, session_factory):
    return register()


@pytest.fixture
def blocking(lane_free_client, session_factory):
    """An email kind whose job runs until it is cancelled; records what each job did."""
    seen: list[tuple[str, str]] = []

    async def job(key, ctx):
        if not _start(ctx, key):
            seen.append((key, "skipped"))
            return
        seen.append((key, "running"))
        while not ctx.cancel.is_set():
            await asyncio.sleep(0.05)
        with ctx.session_factory() as s:
            s.execute(
                update(Scan).where(Scan.id == key).values(status="cancelled", finished_at=utcnow())
            )
            s.commit()
        seen.append((key, "cancelled"))

    register(start_job=job)
    return seen


def upload_zip(client, tmp_path, files) -> str:
    archive = make_zip(tmp_path, files)
    r = client.post(
        "/api/uploads", files={"file": ("p.zip", archive.read_bytes(), "application/zip")}
    )
    assert r.status_code == 201, r.text
    return r.json()["upload_id"]


def wait_for_status(client, scan_id: str, status: str, timeout_s: float = 10.0) -> dict:
    deadline = time.monotonic() + timeout_s
    body: dict = {}
    while time.monotonic() < deadline:
        body = client.get(f"/api/scans/{scan_id}").json()
        if body["status"] == status:
            return body
        time.sleep(0.05)
    raise AssertionError(f"scan {scan_id} never reached {status}: {body}")


def _counts(session_factory) -> tuple[int, int]:
    with session_factory() as s:
        return (
            s.scalar(select(func.count()).select_from(Scan)),
            s.scalar(select(func.count()).select_from(Attestation)),
        )


def test_a_lane_kind_registered_at_startup_is_cleared_by_the_fixture(
    fake_lane_plugin, lane_free_client
):
    assert kinds.scan_kind("network") is None
    r = lane_free_client.post("/api/scans", json={**BODY, "kind": "network"})
    assert r.status_code == 422 and r.json()["error"]["code"] == "unknown_scan_kind"


def test_a_body_without_kind_or_with_kind_code_is_still_a_code_scan(lane_free_client, tmp_path):
    for extra in ({}, {"kind": "code"}):
        upload = upload_zip(lane_free_client, tmp_path, {"app.py": b"print(1)\n"})
        r = lane_free_client.post("/api/scans", json={"upload_id": upload, "mode": "full", **extra})
        assert r.status_code == 202
        scan = wait_for_scan(lane_free_client, r.json()["scan_id"])
        assert (scan["kind"], scan["target"], scan["network"], scan["email"]) == (
            "code",
            None,
            None,
            None,
        )
        assert scan["status"] == "done" and scan["display_name"] == "p.zip"


def test_code_validation_errors_keep_their_envelope(lane_free_client):
    r = lane_free_client.post("/api/scans", json={"mode": "full"})
    assert r.status_code == 422
    assert r.json()["error"] == {
        "code": "validation_error",
        "message": "Request validation failed",
        "hint": "body.upload_id: Field required",
    }
    r = lane_free_client.post(
        "/api/scans", json={"kind": "code", "upload_id": "u" * 26, "mode": "x"}
    )
    assert r.status_code == 422
    assert r.json()["error"]["hint"] == "body.mode: Input should be 'full' or 'targeted'"
    for raw, hint in (
        (b"[]", "body: " + DICT_OR_OBJECT),
        (b'{"upload_id": "u", "mode": "full", "ai": []}', "body.ai: " + DICT_OR_OBJECT),
        (b"null", "body: Field required"),
        (b"", "body: Field required"),
    ):
        r = lane_free_client.post(
            "/api/scans", content=raw, headers={"Content-Type": "application/json"}
        )
        assert (r.status_code, r.json()["error"]["hint"]) == (422, hint)


@pytest.mark.parametrize("kind", ["ftp", "network", 5])
def test_unknown_kind_is_refused_with_its_own_code(lane_free_client, session_factory, kind):
    r = lane_free_client.post("/api/scans", json={**BODY, "kind": kind})
    assert r.status_code == 422
    assert r.json()["error"] == {
        "code": "unknown_scan_kind",
        "message": f"Unknown scan kind: {kind}",
        "hint": "Use one of: code, network, email",
    }
    assert _counts(session_factory) == (0, 0)


def test_a_registered_kind_creates_its_scan_and_attestation_and_runs_its_job(
    lane_free_client, session_factory, email_kind
):
    r = lane_free_client.post("/api/scans", json=BODY)
    assert r.status_code == 202
    scan = wait_for_scan(lane_free_client, r.json()["scan_id"])
    assert scan["status"] == "done" and (scan["kind"], scan["mode"]) == ("email", "email")
    assert scan["display_name"] == LABEL and scan["upload_id"] is None
    assert scan["project_id"] is None and scan["code_available"] is False
    assert len(scan["target"]["pasted"]) == 2048 and scan["email"] == {"mode": "pasted"}
    assert scan["network"] is None and scan["categories"] == ["email_auth"]
    with session_factory() as s:
        a = s.scalars(select(Attestation)).one()
        assert (
            a.scan_id,
            a.kind,
            a.target,
            a.owned,
            a.retyped,
            a.confirmed_public,
            a.text_version,
        ) == (scan["id"], "email", "shop.dev", True, None, None, "email-v1")
        row = s.get(Scan, scan["id"])
        assert len(row.target_json) > 3000  # stored whole; only ScanOut.target is cut
        assert (row.workspace_path, row.ai_options_json) == (
            None,
            '{"triage": false, "review": false}',
        )
    listed = lane_free_client.get("/api/scans").json()["items"]
    assert [(i["id"], i["kind"], i["display_name"]) for i in listed] == [
        (scan["id"], "email", LABEL)
    ]


def test_validation_errors_inside_validate_payload_use_the_validation_envelope(
    lane_free_client, session_factory
):
    class Strict(BaseModel):
        model_config = ConfigDict(extra="forbid")
        kind: str

    def strict(ctx, body):
        Strict.model_validate(body)
        return PLAN

    register(validate_payload=strict)
    r = lane_free_client.post("/api/scans", json=BODY)
    assert r.status_code == 422
    error = r.json()["error"]
    assert (error["code"], error["message"]) == ("validation_error", "Request validation failed")
    assert "body.target: Extra inputs are not permitted" in error["hint"]
    assert _counts(session_factory) == (0, 0)


def test_api_errors_from_validate_payload_pass_through(lane_free_client, session_factory):
    def refuse(ctx, body):
        raise ApiError(403, "dns_live_disabled", "Live DNS lookups are turned off", "Turn it on")

    register(validate_payload=refuse)
    r = lane_free_client.post("/api/scans", json=BODY)
    assert r.status_code == 403
    assert r.json()["error"] == {
        "code": "dns_live_disabled",
        "message": "Live DNS lookups are turned off",
        "hint": "Turn it on",
    }
    assert _counts(session_factory) == (0, 0)


def test_an_async_validate_payload_is_awaited(lane_free_client, session_factory, settings):
    seen: list[tuple[CreateContext, dict]] = []

    async def validate_async(ctx, body):
        seen.append((ctx, dict(body)))
        return PLAN

    register(validate_payload=validate_async)
    r = lane_free_client.post("/api/scans", json=BODY)
    assert r.status_code == 202
    assert wait_for_scan(lane_free_client, r.json()["scan_id"])["status"] == "done"
    ctx, body = seen[0]
    assert body == BODY and ctx.session_factory is session_factory
    assert ctx.settings == settings and ctx.app_settings["allow_dns_live"] is False


def test_long_or_missing_labels_are_clamped(lane_free_client, session_factory):
    # A lane string never makes the create endpoint raise (R94): it is shortened or replaced.
    long = "x" * 200
    for label, shown in ((long, "x" * 119 + "…"), (None, "Email check"), ("", "Email check")):
        target = {**PLAN.target, "label": label}
        plan = ScanPlan(PLAN.mode, PLAN.categories, target, PLAN.attestation)
        register(validate_payload=lambda ctx, body, plan=plan: plan)
        r = lane_free_client.post("/api/scans", json=BODY)
        assert r.status_code == 202
        scan = wait_for_scan(lane_free_client, r.json()["scan_id"])
        assert scan["display_name"] == shown and scan["target"]["label"] == shown
        with session_factory() as s:
            assert json.loads(s.get(Scan, scan["id"]).target_json)["label"] == shown
    missing = {k: v for k, v in PLAN.target.items() if k != "label"}
    register(
        validate_payload=lambda ctx, body: ScanPlan(
            PLAN.mode, PLAN.categories, missing, PLAN.attestation
        )
    )
    r = lane_free_client.post("/api/scans", json=BODY)
    assert r.status_code == 202
    assert wait_for_scan(lane_free_client, r.json()["scan_id"])["display_name"] == "Email check"
    assert kinds.clamp_label("email", "") == "Email check"
    assert kinds.clamp_label("network", 5) == "Network check"
    assert kinds.clamp_label("email", "x" * 120) == "x" * 120


def test_plan_egress_rows_become_egress_events(lane_free_client, session_factory):
    row = EgressRow("queued", "info", "tcp nas.local → resolved 10.0.0.5 (4 ms)", "nas.local")
    plan = ScanPlan(PLAN.mode, PLAN.categories, PLAN.target, PLAN.attestation, egress=(row,))
    register(validate_payload=lambda ctx, body: plan)
    scan_id = lane_free_client.post("/api/scans", json=BODY).json()["scan_id"]
    scan = wait_for_scan(lane_free_client, scan_id)
    egress = [e for e in scan["events"] if e["type"] == "egress"]
    assert [(e["phase"], e["level"], e["message"], e["file"]) for e in egress] == [
        ("queued", "info", row.message, "nas.local")
    ]
    assert egress[0]["progress_pct"] is None


def test_queued_non_code_scan_cancels_at_once(lane_free_client, session_factory, blocking):
    first = lane_free_client.post("/api/scans", json=BODY).json()["scan_id"]
    wait_for_status(lane_free_client, first, "running")
    second = lane_free_client.post("/api/scans", json=BODY).json()["scan_id"]
    assert lane_free_client.post(f"/api/scans/{second}/cancel", json={}).status_code == 202
    assert lane_free_client.get(f"/api/scans/{second}").json()["status"] == "cancelled"
    assert lane_free_client.post(f"/api/scans/{first}/cancel", json={}).status_code == 202
    assert wait_for_scan(lane_free_client, first)["status"] == "cancelled"
    assert wait_for_scan(lane_free_client, second)["status"] == "cancelled"
    deadline = time.monotonic() + 5
    while (second, "skipped") not in blocking and time.monotonic() < deadline:
        time.sleep(0.05)
    assert blocking == [(first, "running"), (first, "cancelled"), (second, "skipped")]
    with session_factory() as s:
        events = s.scalars(select(ScanEvent.message).where(ScanEvent.scan_id == second)).all()
    assert events == ["Cancelled by user"]  # the skipped job wrote nothing


def test_waiting_for_names_a_non_code_scan_by_its_label(lane_free_client, tmp_path, blocking):
    email_id = lane_free_client.post("/api/scans", json=BODY).json()["scan_id"]
    wait_for_status(lane_free_client, email_id, "running")
    upload = upload_zip(lane_free_client, tmp_path, {"app.py": b"print(1)\n"})
    code_id = lane_free_client.post(
        "/api/scans", json={"upload_id": upload, "mode": "full"}
    ).json()["scan_id"]
    assert lane_free_client.get(f"/api/scans/{code_id}").json()["waiting_for"] == {
        "kind": "email_scan",
        "scan_id": email_id,
        "display_name": LABEL,
    }
    assert lane_free_client.get(f"/api/scans/{email_id}").json()["waiting_for"] is None
    lane_free_client.post(f"/api/scans/{email_id}/cancel", json={})
    assert wait_for_scan(lane_free_client, email_id)["status"] == "cancelled"
    assert wait_for_scan(lane_free_client, code_id)["status"] == "done"


def test_deleting_a_non_code_scan_removes_its_attestation(
    lane_free_client, session_factory, email_kind
):
    one = lane_free_client.post("/api/scans", json=BODY).json()["scan_id"]
    wait_for_scan(lane_free_client, one)
    assert lane_free_client.delete(f"/api/scans/{one}").status_code == 204
    assert _counts(session_factory) == (0, 0)
    two = lane_free_client.post("/api/scans", json=BODY).json()["scan_id"]
    wait_for_scan(lane_free_client, two)
    r = lane_free_client.post("/api/scans/delete", json={"ids": [two]})
    assert r.json() == {"deleted": 1, "not_found": []}
    assert _counts(session_factory) == (0, 0)


def test_a_crashing_owning_job_marks_its_scan_failed(lane_free_client, session_factory):
    async def crash(key, ctx):
        raise RuntimeError("boom")

    register(start_job=crash)
    scan = wait_for_scan(
        lane_free_client, lane_free_client.post("/api/scans", json=BODY).json()["scan_id"]
    )
    assert scan["status"] == "failed" and scan["error"] == "The scan stopped unexpectedly."
    assert scan["events"][-1]["message"] == "The scan stopped unexpectedly. Start the check again."
    assert scan["events"][-1]["level"] == "error"


def test_diagnostics_extra_carries_non_scanner_keys(lane_free_client, session_factory):
    scan_id = seed_scan(session_factory, None)
    ScanEvents(session_factory, scan_id).diagnostic("dns", {"queries": 3})
    ScanEvents(session_factory, scan_id).diagnostic("hooks", {})
    ScanEvents(session_factory, scan_id).diagnostic("analyzer", {"ran": True})
    body = lane_free_client.get(f"/api/scans/{scan_id}/diagnostics").json()
    assert body["extra"] == {"dns": {"queries": 3}} and body["hooks"] == {}


def test_old_rows_serialise_as_code_scans(lane_free_client, session_factory):
    scan_id = seed_scan(session_factory, None)
    body = lane_free_client.get(f"/api/scans/{scan_id}").json()
    assert (body["kind"], body["target"], body["network"], body["email"]) == (
        "code",
        None,
        None,
        None,
    )


def test_a_kind_whose_lane_is_not_loaded_still_serialises(lane_free_client, session_factory):
    target = {"label": "nas", "ips": ["10.0.0.5"]}
    scan_id = seed_scan(session_factory, None, kind="network", target=target)
    body = lane_free_client.get(f"/api/scans/{scan_id}").json()
    assert (body["kind"], body["display_name"], body["target"]) == ("network", "nas", target)
    assert body["network"] is None and body["email"] is None
    assert lane_free_client.get("/api/scans").json()["items"][0]["target"] == target
