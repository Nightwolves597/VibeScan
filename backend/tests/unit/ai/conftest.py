import pytest

from app.ai import models
from app.config import Settings
from tests.ai_helpers import add_scan, make_db

GIB = 1024**3


@pytest.fixture
def sf(settings: Settings):
    factory = make_db(settings)
    add_scan(factory, "s1")
    return factory


@pytest.fixture(autouse=True)
def plenty_of_ram(monkeypatch: pytest.MonkeyPatch) -> None:
    """AI code reads RAM through the `app.ai.models` module attributes; give it plenty."""
    monkeypatch.setattr(models, "available_ram", lambda: 64 * GIB)
    monkeypatch.setattr(models, "total_ram", lambda: 32 * GIB)
