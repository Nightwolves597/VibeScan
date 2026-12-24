"""Ownership wording, the shared attestation body and GET /api/attestations/{kind}."""

import pytest
from fastapi.exceptions import RequestValidationError

from app.attest import ATTESTATION_TEXTS, check_attestation
from app.errors import ApiError


def test_missing_or_unticked_attestation_is_required():
    for raw in (None, "yes", {}, {"owned": False, "text_version": "email-v1"}):
        with pytest.raises(ApiError) as exc:
            check_attestation("email", raw)
        e = exc.value
        assert (e.status, e.code, e.message, e.hint) == (
            422,
            "attestation_required",
            "Confirm that you own what you are checking",
            "Tick the box to confirm you own it or may check it",
        )


def test_an_old_wording_version_is_outdated():
    with pytest.raises(ApiError) as exc:
        check_attestation("network", {"owned": True, "text_version": "net-v0"})
    assert (exc.value.status, exc.value.code, exc.value.hint) == (
        409,
        "attestation_outdated",
        "Reload the page",
    )
    assert exc.value.message == "The ownership statement changed since this page loaded"


def test_a_valid_attestation_parses_and_extra_keys_are_refused():
    a = check_attestation(
        "network", {"owned": True, "text_version": "net-v1", "retyped": "nas.local"}
    )
    assert (a.owned, a.retyped, a.confirmed_public) == (True, "nas.local", False)
    with pytest.raises(RequestValidationError) as exc:
        check_attestation("email", {"owned": True, "text_version": "email-v1", "scope": "x"})
    assert exc.value.errors()[0]["loc"] == ("body", "attestation", "scope")


def test_an_unknown_kind_is_a_programming_error():
    with pytest.raises(ValueError):
        check_attestation("ftp", {"owned": True, "text_version": "net-v1"})


def test_wording_is_versioned_and_verbatim():
    net, mail = ATTESTATION_TEXTS["network"], ATTESTATION_TEXTS["email"]
    assert (net.text_version, mail.text_version) == ("net-v1", "email-v1")
    assert net.statement == (
        "I own this device, or I have written permission from its owner to test it."
    )
    assert mail.statement == "I own these domains or I am authorised to check them."
    assert mail.explanation is None and mail.public_text is None
    assert net.public_text.startswith("{host} is on the public internet ({ip}).")
    assert net.explanation.startswith("VibeScan will connect from this computer")
    assert net.explanation.endswith("can be illegal, even when nothing breaks.")


def test_get_attestation_returns_the_wording(client):
    r = client.get("/api/attestations/network", headers={"X-VibeScan": ""})
    assert r.status_code == 200
    body = r.json()
    assert set(body) == {"kind", "text_version", "explanation", "statement", "public_text"}
    assert (body["kind"], body["text_version"]) == ("network", "net-v1")
    assert client.get("/api/attestations/email").json()["explanation"] is None


def test_get_attestation_of_an_unknown_kind_is_404(client):
    r = client.get("/api/attestations/ftp")
    assert r.status_code == 404
    assert r.json()["error"] == {
        "code": "not_found",
        "message": "No ownership statement for ftp",
        "hint": "Use network or email",
    }
