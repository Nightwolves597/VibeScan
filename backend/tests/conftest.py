"""Shared fixtures (contract): tmp_data_dir, settings, app, client, session_factory.

Plus `capabilities_file` (autouse): a default data/capabilities.json so app start-up in tests
never probes Bandit with a subprocess; `no_real_network` (autouse, R88, R100): no test reaches a
host other than this machine (the guard lives in `tests/netguard.py`); `reset_netpolicy`
(autouse): egress sessions never leak.
"""

import json
from collections.abc import Iterator
from pathlib import Path

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient

from app import netpolicy
from app.api import serializers
from app.config import Settings, get_settings
from app.jobs import hooks, kinds
from tests import netguard
from tests.fakes.ollama import FakeOllamaServer
from tests.netguard import RealNetworkBlocked  # noqa: F401  (re-exported for older imports)

FIXTURE_PROJECTS = Path(__file__).parent / "fixtures" / "projects"

DEFAULT_CAPABILITIES = {
    "semgrep": {"available": False, "version": None, "reason": "not installed"},
    "bandit": {"available": True, "version": "1.9.4"},
    "written_at": "2026-10-16T12:00:00Z",
}


@pytest.fixture(autouse=True)
def reset_hooks() -> Iterator[None]:
    """Hooks, the bound app loop, the job and scan-kind registries and the AI loaders never leak."""
    yield
    hooks.clear_hooks()
    kinds.clear_scan_kinds()
    hooks.set_app_loop(None)
    serializers.reset_ai_loaders()


@pytest.fixture(autouse=True)
def no_real_network(monkeypatch: pytest.MonkeyPatch) -> None:
    """Only this machine is reachable: sockets, lookups, asyncio loops, lane openers (R100)."""
    netguard.install(monkeypatch)


@pytest.fixture(autouse=True)
def reset_netpolicy() -> Iterator[None]:
    yield
    netpolicy.reset_for_tests()


@pytest.fixture
def tmp_data_dir(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Iterator[Path]:
    data = tmp_path / "data"
    monkeypatch.setenv("VIBESCAN_DATA_DIR", str(data))
    # No background retention sweep racing the test body; its own tests switch it back on.
    monkeypatch.setenv("VIBESCAN_RETENTION_SWEEP", "false")
    get_settings.cache_clear()
    yield data
    get_settings.cache_clear()


@pytest.fixture(autouse=True)
def capabilities_file(tmp_data_dir: Path) -> Path:
    tmp_data_dir.mkdir(parents=True, exist_ok=True)
    path = tmp_data_dir / "capabilities.json"
    path.write_text(json.dumps(DEFAULT_CAPABILITIES), encoding="utf-8")
    return path


@pytest.fixture
def fake_ollama(tmp_data_dir: Path, monkeypatch: pytest.MonkeyPatch) -> Iterator[FakeOllamaServer]:
    """A started fake Ollama; Settings point at it. Request it before `settings`/`app`/`client`."""
    with FakeOllamaServer() as server:
        monkeypatch.setenv("VIBESCAN_OLLAMA_URL", server.url)
        get_settings.cache_clear()
        yield server
    get_settings.cache_clear()


@pytest.fixture
def settings(tmp_data_dir: Path) -> Settings:
    return get_settings()


@pytest.fixture
def app(settings: Settings) -> FastAPI:
    from app.main import create_app  # lazy: lets this file load before main.py exists (B-12)

    return create_app(settings)


@pytest.fixture
def client(app: FastAPI) -> Iterator[TestClient]:
    with TestClient(app, base_url="http://127.0.0.1", headers={"X-VibeScan": "1"}) as c:
        yield c


@pytest.fixture
def session_factory(app: FastAPI, client: TestClient):
    return app.state.session_factory
