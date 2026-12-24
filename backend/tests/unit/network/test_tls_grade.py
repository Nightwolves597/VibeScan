import pytest

from app.network.observations import CertFacts, TlsObs
from app.network.tls_check import grade

GOOD = dict(
    subject="localhost",
    issuer="VibeScan Test CA",
    sans=["localhost"],
    serial="01",
    not_before="2026-01-01T00:00:00Z",
    not_after="2027-01-01T00:00:00Z",
    days_left=90,
    key="RSA 2048",
    key_bits=2048,
    sig_hash="sha256",
    self_signed=False,
    trusted=True,
    name_ok=True,
)
MODERN = {
    "tls1_3": "offered",
    "tls1_2": "offered",
    "tls1_1": "not_offered",
    "tls1_0": "not_offered",
}
SAFE = {"broken": "not_offered", "static_rsa": "not_offered"}


def obs(cert=None, versions=None, weak=None):
    return TlsObs(
        "",
        {**MODERN, **(versions or {})},
        {},
        {**SAFE, **(weak or {})},
        CertFacts(**{**GOOD, **(cert or {})}),
        None,
        False,
    )


@pytest.mark.parametrize(
    ("o", "public", "expected"),
    [
        (obs(), False, "A"),
        (obs(), True, "B"),
        (obs(cert={"days_left": -1}), False, "F"),
        (obs(weak={"broken": "offered"}), False, "F"),
        (obs(cert={"key": "RSA 1000", "key_bits": 1000}), False, "F"),
        (obs(versions={"tls1_0": "offered"}), False, "C"),
        (obs(cert={"self_signed": True, "trusted": False}), False, "C"),
        (obs(cert={"name_ok": False}), False, "C"),
        (obs(cert={"sig_hash": "sha1"}), False, "C"),
        (obs(cert={"key": "RSA 1024", "key_bits": 1024}), False, "C"),
        (obs(weak={"static_rsa": "offered"}), False, "B"),
        (obs(cert={"days_left": 20}), False, "B"),
        (obs(versions={"tls1_3": "not_offered"}), False, "B"),
        (
            obs(
                versions={"tls1_1": "unavailable", "tls1_0": "unavailable"},
                weak={"broken": "unavailable", "static_rsa": "unavailable"},
            ),
            False,
            "A?",
        ),
        (TlsObs("?", {}, {}, {}, None, "handshake_failed", False), False, "?"),
    ],
)
def test_grade_table(o, public, expected):
    assert grade(o, missing_hsts=public) == expected
