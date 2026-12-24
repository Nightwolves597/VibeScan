"""The email kind's request validation, public target and result shape (spec §10.1, R60)."""

import hashlib

import pytest
from pydantic import ValidationError

from app.db.settings_store import read_settings
from app.email.kind import public_target, result_shape, validate_payload
from app.email.model import Issue
from app.email.rules import subject_of
from app.errors import ApiError
from app.jobs.kinds import AttestationRecord, CreateContext

ATT = {"owned": True, "text_version": "email-v1"}


def ctx(settings, sf, **app):
    return CreateContext(sf, settings, {**read_settings(sf), **app})


def body(**target):
    return {
        "kind": "email",
        "target": {"domains": ["shop.dev"], "mode": "pasted", "pasted": "v=spf1 +all", **target},
        "attestation": ATT,
    }


def err(fn):
    with pytest.raises(ApiError) as exc:
        fn()
    return exc.value.status, exc.value.code


def test_a_pasted_check_plans_one_scan(settings, session_factory):
    plan = validate_payload(ctx(settings, session_factory), body(source_scan_id="01JC"))
    assert (plan.mode, plan.categories) == ("email", ["email_auth"])
    assert plan.target == {
        "label": "Email · shop.dev",
        "domains": ["shop.dev"],
        "mode": "pasted",
        "pasted": "v=spf1 +all",
        "declared_absent": {},
        "selectors": [],
        "source_scan_id": "01JC",
    }
    assert plan.attestation == AttestationRecord("shop.dev", None, None, "email-v1")


def test_idn_domain_is_stored_as_its_a_label(settings, session_factory):
    # A bare value with two or more domains is unattributed, so the paste names its owner.
    plan = validate_payload(
        ctx(settings, session_factory),
        body(
            domains=["Bücher.de", "bücher.de", "b.dev", "c.dev"],
            pasted='b.dev. 300 IN TXT "v=spf1 -all"',
        ),
    )
    assert plan.target["domains"] == ["xn--bcher-kva.de", "b.dev", "c.dev"]
    assert plan.target["label"] == "Email · xn--bcher-kva.de +2"


def test_check_order_and_codes(settings, session_factory):
    c = ctx(settings, session_factory)
    assert err(lambda: validate_payload(c, {**body(), "attestation": None})) == (
        422,
        "attestation_required",
    )
    assert err(
        lambda: validate_payload(c, {**body(), "attestation": {**ATT, "text_version": "email-v0"}})
    ) == (409, "attestation_outdated")
    with pytest.raises(ValidationError):
        validate_payload(c, body(mode="dns"))
    # spec §10.1: paste_too_large comes after domain_not_allowed and dns_live_disabled (Minor 5)
    big = "x" * 65_537
    assert err(
        lambda: validate_payload(c, body(pasted=big, domains=["shop.local"], mode="live"))
    ) == (
        422,
        "domain_not_allowed",
    )
    assert err(lambda: validate_payload(c, body(pasted=big, mode="live"))) == (
        403,
        "dns_live_disabled",
    )
    assert err(lambda: validate_payload(c, body(pasted=big))) == (422, "paste_too_large")
    assert err(lambda: validate_payload(c, body(domains=["shop.local"], mode="live"))) == (
        422,
        "domain_not_allowed",
    )
    assert err(lambda: validate_payload(c, body(mode="live"))) == (403, "dns_live_disabled")
    assert err(lambda: validate_payload(c, body(pasted="hello"))) == (422, "paste_empty")
    assert err(lambda: validate_payload(c, body(pasted="  "))) == (422, "paste_empty")
    assert err(lambda: validate_payload(c, body(domains=["a.dev", "b.dev"]))) == (
        422,
        "paste_unattributed",
    )
    assert err(lambda: validate_payload(c, body(declared_absent={"other.dev": ["dmarc"]}))) == (
        422,
        "validation_error",
    )
    assert err(lambda: validate_payload(c, body(selectors=["a_b"]))) == (422, "validation_error")


def test_live_mode_with_the_opt_in(settings, session_factory):
    plan = validate_payload(
        ctx(settings, session_factory, allow_dns_live=True),
        body(mode="live", pasted=None, selectors=["S1"], declared_absent={"shop.dev": ["dmarc"]}),
    )
    assert (plan.target["mode"], plan.target["selectors"], plan.target["declared_absent"]) == (
        "live",
        ["s1"],
        {},
    )
    with pytest.raises(ApiError) as exc:
        validate_payload(
            ctx(settings, session_factory, allow_dns_live=True),
            body(mode="live", domains=["example.com"]),
        )
    assert exc.value.message == "example.com is a private name, so it cannot be looked up"


def test_example_com_is_fine_when_pasted(settings, session_factory):
    plan = validate_payload(ctx(settings, session_factory), body(domains=["example.com"]))
    assert plan.target["domains"] == ["example.com"]


LONG = ".".join(["a" * 63, "b" * 63, "c" * 63, "d" * 61])  # 253 chars


def test_a_253_char_domain_fits_the_label_and_subject_caps(settings, session_factory):
    assert len(LONG) == 253
    plan = validate_payload(ctx(settings, session_factory), body(domains=[LONG]))
    assert len(plan.target["label"]) == 120 and plan.target["label"].endswith("…")
    issue = Issue(
        "spf.include_unverified",
        LONG,
        "spf",
        LONG,
        {"target": "_spf." + LONG, "value": "not pasted"},
        "",
    )
    subject = subject_of(issue)
    full = f"{LONG}#_spf.{LONG}"
    assert len(subject) == 300
    assert subject == full[:283] + "~" + hashlib.sha1(full.encode()).hexdigest()[:16]
    assert subject_of(Issue("spf.missing", "shop.dev", "spf", "shop.dev", {}, "")) == "shop.dev"


def test_public_target_and_result_shape():
    t = public_target({"label": "Email · a.dev", "domains": ["a.dev"], "pasted": "x" * 3000})
    assert len(t["pasted"]) == 2048 and t["pasted_chars"] == 3000
    assert result_shape({"email": {"mode": "pasted"}}) == {"mode": "pasted"}
    assert result_shape({"email": []}) is None


def test_declared_absent_alone_is_not_a_record(settings, session_factory):
    c = ctx(settings, session_factory)
    declared = {"shop.dev": ["dmarc"]}
    assert err(lambda: validate_payload(c, body(pasted="hello", declared_absent=declared))) == (
        422,
        "paste_empty",
    )
    plan = validate_payload(c, body(declared_absent={"Shop.dev.": ["dmarc", "dmarc", "mx"]}))
    assert plan.target["declared_absent"] == {"shop.dev": ["dmarc", "mx"]}


def test_records_of_another_domain_only_are_empty_for_one_domain(settings, session_factory):
    c = ctx(settings, session_factory)
    other = 'other.dev. 300 IN TXT "v=spf1 -all"'
    assert err(lambda: validate_payload(c, body(pasted=other))) == (422, "paste_empty")
    assert err(lambda: validate_payload(c, body(pasted=other, domains=["a.dev", "b.dev"]))) == (
        422,
        "paste_unattributed",
    )


def test_selectors_are_lower_cased_and_de_duplicated(settings, session_factory):
    plan = validate_payload(ctx(settings, session_factory), body(selectors=["S1", "s1", "google"]))
    assert plan.target["selectors"] == ["s1", "google"]


def test_public_target_without_pasted_is_kept_as_stored():
    target = {"label": "Email · a.dev", "domains": ["a.dev"], "mode": "live"}
    assert public_target(target) == target


def test_the_hard_off_refuses_live_and_keeps_pasted(settings, session_factory):  # R106
    off = settings.model_copy(update={"network_off": True})
    c = ctx(off, session_factory, allow_dns_live=True)
    with pytest.raises(ApiError) as exc:
        validate_payload(c, body(mode="live", pasted=None))
    assert (exc.value.status, exc.value.code) == (403, "dns_live_disabled")
    assert "VIBESCAN_NETWORK_OFF" in exc.value.message
    assert validate_payload(c, body()).target["mode"] == "pasted"
    on = ctx(settings, session_factory, allow_dns_live=True)
    assert validate_payload(on, body(mode="live", pasted=None)).target["mode"] == "live"
