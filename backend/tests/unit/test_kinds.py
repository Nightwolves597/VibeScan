import pytest

from app import main
from app.jobs import hooks, kinds
from app.jobs.kinds import AttestationRecord, ScanPlan

PLAN = ScanPlan(
    mode="email",
    categories=["email_auth"],
    target={"label": "Email · shop.dev", "domains": ["shop.dev"], "pasted": "x" * 3000},
    attestation=AttestationRecord("shop.dev", None, None, "email-v1"),
)


async def job(key, ctx):
    return None


def validate(ctx, body):
    return PLAN


def test_register_scan_kind_registers_an_owning_job_kind():
    spec = kinds.register_scan_kind(
        "email", validate_payload=validate, start_job=job, result_shape=lambda s: s.get("email")
    )
    assert spec.job_kind == "email_scan" and kinds.scan_kind("email") is spec
    assert hooks.job_kind("email_scan") is job
    assert hooks.owns_scan("email_scan") and hooks.owns_scan("scan")
    assert not hooks.owns_scan("ai_run")
    assert hooks.job_scan_id("email_scan", "s1") == "s1"
    assert hooks.job_scan_id("ai_run", "ai:s1") == "s1"
    assert kinds.scan_kinds() == ["email"]
    assert spec.public_target({"a": 1}) == {"a": 1}


def test_re_registering_a_kind_replaces_it_and_keeps_its_order():
    kinds.register_scan_kind("network", validate_payload=validate, start_job=job, result_shape=dict)
    kinds.register_scan_kind("email", validate_payload=validate, start_job=job, result_shape=dict)
    again = kinds.register_scan_kind(
        "network", validate_payload=validate, start_job=job, result_shape=dict
    )
    assert kinds.scan_kind("network") is again and kinds.scan_kinds() == ["network", "email"]


def test_a_plain_job_kind_does_not_own_its_scan():
    hooks.register_job_kind("ai_calibrate", job)
    assert not hooks.owns_scan("ai_calibrate")
    hooks.register_job_kind("email_scan", job, owns_scan=True)
    hooks.register_job_kind("email_scan", job)  # re-registering without the flag drops it
    assert not hooks.owns_scan("email_scan") and hooks.job_scan_id("email_scan", "s1") is None


def test_the_plugin_and_router_slots_name_all_three_lanes():
    assert hooks.PLUGIN_MODULES == ("app.ai.plugin", "app.network.plugin", "app.email.plugin")
    assert main.OPTIONAL_ROUTER_MODULES == (
        "app.api.ai",
        "app.api.routes",
        "app.api.network",
        "app.api.email",
    )


def test_only_network_and_email_can_be_registered():
    assert kinds.NONCODE_KINDS == ("network", "email")
    for bad in ("code", "scan", "ftp"):
        with pytest.raises(ValueError):
            kinds.register_scan_kind(
                bad, validate_payload=validate, start_job=job, result_shape=dict
            )
    assert kinds.scan_kinds() == []


def test_clear_hooks_forgets_owning_job_kinds_and_clear_scan_kinds_forgets_kinds():
    kinds.register_scan_kind("network", validate_payload=validate, start_job=job, result_shape=dict)
    hooks.clear_hooks()
    assert not hooks.owns_scan("network_scan") and hooks.job_scan_id("network_scan", "s1") is None
    kinds.clear_scan_kinds()
    assert kinds.scan_kind("network") is None and kinds.scan_kinds() == []
