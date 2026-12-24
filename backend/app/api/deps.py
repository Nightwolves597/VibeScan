"""FastAPI dependencies that read request.app.state (populated by main.build_lifespan)."""

from typing import Annotated, Any

from fastapi import Depends, Request
from sqlalchemy.orm import Session, sessionmaker

from app.capabilities import Capabilities
from app.config import Settings
from app.db.session import SCHEMA_HINT
from app.errors import ApiError

# SQLite integers are 64-bit signed: a larger path/query integer reaches the driver as an
# OverflowError (a 500), so routes bound their integer parameters with this.
MAX_SQLITE_INT = 2**63 - 1


def get_app_settings(request: Request) -> Settings:
    return request.app.state.settings


def get_session_factory(request: Request) -> sessionmaker[Session]:
    state = request.app.state
    factory = getattr(state, "session_factory", None)
    if factory is None or not getattr(state, "schema_ok", False):
        raise ApiError(
            503,
            "schema_mismatch",
            "The local database cannot be used right now.",
            SCHEMA_HINT,
        )
    return factory


def get_capabilities(request: Request) -> Capabilities:
    return request.app.state.capabilities


def get_runner(request: Request) -> Any:
    """The JobRunner once the jobs part installs it in the lifespan; None until then."""
    return getattr(request.app.state, "runner", None)


SettingsDep = Annotated[Settings, Depends(get_app_settings)]
SessionFactoryDep = Annotated[sessionmaker[Session], Depends(get_session_factory)]
CapabilitiesDep = Annotated[Capabilities, Depends(get_capabilities)]
