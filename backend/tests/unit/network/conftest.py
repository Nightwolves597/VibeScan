"""Fixtures for the network module's unit tests: a test PKI, a started NetBox, a name table.

The loopback-only transport guard is the shared autouse one in `tests/netguard.py` (R100).
"""

import socket
from collections.abc import Iterator

import pytest

from app.network import transport
from tests.fakes.netbox import NetBox
from tests.fakes.tls_certs import TestPki, make_pki


@pytest.fixture(scope="session")
def pki() -> TestPki:
    return make_pki()


@pytest.fixture
def netbox() -> Iterator[NetBox]:
    with NetBox() as box:
        yield box


@pytest.fixture
def resolver(monkeypatch: pytest.MonkeyPatch) -> dict[str, list[str]]:
    """A mutable name → addresses table installed as `transport.RESOLVER`; unknown names fail."""
    table: dict[str, list[str]] = {}

    def resolve(host: str) -> list[str]:
        try:
            return list(table[host])
        except KeyError:
            raise socket.gaierror(socket.EAI_NONAME, f"{host} is not in the test table") from None

    monkeypatch.setattr(transport, "RESOLVER", resolve)
    return table
