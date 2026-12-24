from types import SimpleNamespace

import pytest

from app.api.deps import get_app_settings, get_capabilities, get_runner, get_session_factory
from app.capabilities import Capabilities
from app.db.session import SCHEMA_HINT
from app.errors import ApiError


def fake_request(**state):
    return SimpleNamespace(app=SimpleNamespace(state=SimpleNamespace(**state)))


def test_reads_settings_capabilities_and_factory_from_app_state():
    caps = Capabilities(bandit_available=True, bandit_version="1.9.4")
    factory = object()
    req = fake_request(settings="S", capabilities=caps, session_factory=factory, schema_ok=True)
    assert get_app_settings(req) == "S"
    assert get_capabilities(req) is caps
    assert get_session_factory(req) is factory
    assert get_runner(req) is None


def test_session_factory_is_503_schema_mismatch_when_db_unusable():
    with pytest.raises(ApiError) as excinfo:
        get_session_factory(fake_request(session_factory=None, schema_ok=False))
    err = excinfo.value
    assert (err.status, err.code, err.hint) == (503, "schema_mismatch", SCHEMA_HINT)
    with pytest.raises(ApiError):
        get_session_factory(fake_request(session_factory=object(), schema_ok=False))


def test_runner_is_returned_once_installed():
    runner = object()
    assert get_runner(fake_request(runner=runner)) is runner
