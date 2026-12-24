"""DKIM parser, stdlib DER key-size reader and evaluator: spec §5.4 vectors K1-K12."""

import base64

import pytest

from app.email.dkim import dkim_issues, rsa_bits
from app.email.model import Observations, RecordObs
from tests.unit.email.vectors import KEYS


def dk(sel, value=None, state="found", source="pasted"):
    return RecordObs(
        "dkim", f"{sel}._domainkey.shop.dev", state, source, (value,) if value else (), selector=sel
    )


def rules(*recs, live=False, tried=0):
    return sorted(
        i.rule
        for i in dkim_issues("shop.dev", Observations(recs), live=live, selectors_tried=tried)
    )


@pytest.mark.parametrize(
    "value,expected",
    [
        (f"v=DKIM1; k=rsa; p={KEYS['rsa512_spki']}", ["dkim.key_weak"]),  # K1
        (f"v=DKIM1; k=rsa; p={KEYS['rsa1024_spki']}", ["dkim.key_1024"]),  # K2
        (f"v=DKIM1; k=rsa; p={KEYS['rsa2048_spki']}", []),  # K3
        (f"v=DKIM1; p={KEYS['rsa2048_pkcs1']}", []),  # K4
        (f"v=DKIM1; k=ed25519; p={KEYS['ed25519_raw']}", []),  # K5
        ("v=DKIM1; p=", ["dkim.revoked"]),  # K6
        (f"v=DKIM1; t=y; p={KEYS['rsa2048_spki']}", ["dkim.testing"]),  # K8
        ("v=DKIM1; p=!!!", ["dkim.malformed"]),  # K9
        (f"v=DKIM1; h=sha1; p={KEYS['rsa2048_spki']}", ["dkim.sha1_only"]),  # K10
        (f"k=rsa; p={KEYS['rsa4096_spki']}", []),
        (
            "v=DKIM1; k=ed25519; p=" + base64.b64encode(b"x" * 31).decode(),
            ["dkim.malformed"],
        ),
    ],
)
def test_vectors(value, expected):
    assert rules(dk("s1", value)) == expected


def test_bits_param_and_rotation():  # K1, K7
    weak = dkim_issues(
        "shop.dev",
        Observations([dk("s1", f"p={KEYS['rsa512_spki']}")]),
        live=False,
        selectors_tried=0,
    )
    assert weak[0].params["bits"] == "512" and weak[0].selector == "s1"
    assert rules(dk("s1", "v=DKIM1; p="), dk("s2", f"p={KEYS['rsa2048_spki']}")) == [
        "dkim.revoked_rotated"
    ]


def test_whitespace_folded_key_is_read():
    key = KEYS["rsa2048_spki"]
    assert rules(dk("s1", f"v=DKIM1; k=rsa; p={key[:60]} {key[60:120]}\n\t{key[120:]}")) == []


def test_der_reader_never_raises():  # K11
    spki = base64.b64decode(KEYS["rsa2048_spki"])
    assert rsa_bits(spki) == 2048 and rsa_bits(base64.b64decode(KEYS["rsa2048_pkcs1"])) == 2048
    for bad in (
        spki[:40],
        b"\x30\x84\xff\xff\xff\xff",
        b"\x30\x82\x01\x22" + b"\x00" * 3,
        b"",
        b"\x02\x01",
        b"\x30" * 5000,
    ):
        assert rsa_bits(bad) is None
    assert rules(dk("s1", "p=" + base64.b64encode(b"\x30\x82\x7f\xff\x02").decode())) == [
        "dkim.malformed"
    ]


def test_none_found_only_after_live_guessing():  # K12
    misses = [dk(s, state="missing", source="live") for s in ("s1", "google")]
    assert rules(*misses, live=True, tried=21) == ["dkim.none_found"]
    assert rules(live=False) == [] and rules(*misses, live=True, tried=0) == []


def test_failed_lookups_are_never_none_found():  # spec §2: lookup failed, never missing (I1)
    failed = [dk(f"s{i}", state="lookup_failed", source="live") for i in range(4)]
    assert rules(*failed, live=True, tried=4) == []
    mixed = [
        dk("s1", state="missing", source="live"),
        dk("s2", state="lookup_failed", source="live"),
    ]
    assert rules(*mixed, live=True, tried=2) == []
    refused = [dk("s1", state="missing", source="live"), dk("s2", state="refused", source="live")]
    assert rules(*refused, live=True, tried=1) == []
