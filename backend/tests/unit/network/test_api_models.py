import pytest
from pydantic import ValidationError

from app.network.api_models import AllowlistIn, NetworkScanCreateIn, NetworkTargetThisMachine

BODY = {"kind": "network", "target": {"mode": "host", "host": "nas.local"}, "attestation": {}}


def test_a_host_body_validates_with_probe_defaults():
    body = NetworkScanCreateIn.model_validate(BODY)
    assert (body.target.mode, body.target.host) == ("host", "nas.local")
    probes = body.probes
    assert (probes.banners, probes.http, probes.tls, probes.rate_limit) == (True, True, True, False)
    assert body.custom_ports == [] and body.attestation == {}


def test_this_machine_and_custom_ports():
    body = NetworkScanCreateIn.model_validate(
        {**BODY, "target": {"mode": "this_machine"}, "custom_ports": [1, 31337, 65535]}
    )
    assert isinstance(body.target, NetworkTargetThisMachine)
    assert body.custom_ports == [1, 31337, 65535]


@pytest.mark.parametrize(
    "extra",
    [
        {"custom_ports": [8080, 8080]},
        {"custom_ports": [0]},
        {"custom_ports": [65536]},
        {"custom_ports": [True]},
        {"custom_ports": list(range(1000, 1021))},
        {"custom_ports": ["8080"]},
        {"project_id": "p1"},
        {"target": {"mode": "this_machine", "host": "x"}},
        {"target": {"mode": "host"}},
        {"target": {"mode": "host", "host": ""}},
        {"target": {"mode": "host", "host": "a" * 256}},
        {"target": {"mode": "range"}},
        {"probes": {"banners": "yes"}},
        {"probes": {"ping": True}},
        {"kind": "code"},
    ],
)
def test_bad_bodies_are_refused(extra):
    with pytest.raises(ValidationError):
        NetworkScanCreateIn.model_validate({**BODY, **extra})


def test_custom_port_messages():
    with pytest.raises(ValidationError, match="custom_ports must be between 1 and 65535"):
        NetworkScanCreateIn.model_validate({**BODY, "custom_ports": [0]})
    with pytest.raises(ValidationError, match="custom_ports must not repeat"):
        NetworkScanCreateIn.model_validate({**BODY, "custom_ports": [8080, 8080]})


def test_attestation_is_required():
    with pytest.raises(ValidationError):
        NetworkScanCreateIn.model_validate({"kind": "network", "target": {"mode": "this_machine"}})


def test_allowlist_round_trips():
    item = AllowlistIn(host="vps.example.net", confirm=True)
    assert AllowlistIn.model_validate(item.model_dump()) == item
    with pytest.raises(ValidationError):
        AllowlistIn.model_validate({"host": "vps.example.net", "confirm": "true"})
    with pytest.raises(ValidationError):
        AllowlistIn.model_validate({"host": "vps.example.net", "confirm": True, "x": 1})
