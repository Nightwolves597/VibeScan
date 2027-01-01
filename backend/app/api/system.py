"""System endpoints: /api/health, /api/categories, GET/PATCH /api/settings.

A PATCH that turns `network_enabled` off also kills every live network egress session (R71).
"""

from fastapi import APIRouter, Request
from sqlalchemy import Engine
from sqlalchemy.exc import SQLAlchemyError
from starlette.concurrency import run_in_threadpool

from app import netpolicy
from app.ai import models as ai_models
from app.api.deps import CapabilitiesDep, SessionFactoryDep, SettingsDep
from app.api.schemas import (
    CategoryOut,
    HealthOut,
    OllamaStatusOut,
    SemgrepStatusOut,
    SettingsOut,
    SettingsPatch,
    ToolStatusOut,
)
from app.capabilities import probe_ollama
from app.db.settings_store import SETTINGS_DEFAULTS, read_settings, write_settings
from app.errors import ApiError
from app.findings.categories import CATEGORY_META, REAL_CATEGORIES, detectors_for
from app.scanners.semgrep_rules import semgrep_rules_status

router = APIRouter(prefix="/api", tags=["system"])


def _db_ping(engine: Engine) -> bool:
    try:
        with engine.connect() as conn:
            conn.exec_driver_sql("SELECT 1")
    except SQLAlchemyError:
        return False
    return True


def _as_tok_s(value: object) -> float | None:
    if isinstance(value, bool) or not isinstance(value, int | float):
        return None
    return float(value)


@router.get("/health", response_model=HealthOut)
async def health(request: Request, settings: SettingsDep, caps: CapabilitiesDep) -> HealthOut:
    state = request.app.state
    db_ok = await run_in_threadpool(_db_ping, state.engine)
    schema_ok = bool(state.schema_ok) and state.session_factory is not None
    stored = dict(SETTINGS_DEFAULTS)
    if db_ok and schema_ok:
        try:
            stored = await run_in_threadpool(read_settings, state.session_factory)
        except SQLAlchemyError:
            # Health must answer even when the file goes bad after start-up.
            db_ok = False
    chosen = stored.get("model_tag")
    rules = await run_in_threadpool(semgrep_rules_status, settings.rules_dir)
    stored_tag = chosen if isinstance(chosen, str) else None
    server = ai_models.server_of(stored)
    if server is None:
        ollama = await probe_ollama(settings.ollama_url)
        model = ai_models.probe_model(stored_tag, ollama)
        ai = await ai_models.health_fields(settings.ollama_url, stored_tag, ollama)
    else:
        ready = await ai_models.quick_check(settings.ollama_url, stored_tag, server)
        ollama = {"reachable": ready.reachable, "version": None}
        model = ready.model
        ai = ai_models.ready_fields(ready)
    return HealthOut(
        status="ok" if db_ok and schema_ok else "degraded",
        db=db_ok,
        schema_ok=schema_ok,
        data_dir=str(settings.data_dir),
        ollama=OllamaStatusOut(
            reachable=ollama["reachable"],
            version=ollama["version"],
            model=model,
            tok_s=_as_tok_s(stored.get("gen_tok_s")),
            cpu_only=server is None and bool(stored.get("ai_force_cpu", True)),
            server=server,
            models=ai["models"],
            version_ok=ai["version_ok"],
            ai_ready=ai["ai_ready"],
            ai_reason=ai["ai_reason"],
        ),
        semgrep=SemgrepStatusOut(
            available=caps.semgrep_available,
            version=caps.semgrep_version,
            reason=caps.semgrep_reason,
            rules_available=rules["available"],
            rule_count=rules["rule_count"],
            rules_fetched_at=rules["fetched_at"],
        ),
        bandit=ToolStatusOut(available=caps.bandit_available, version=caps.bandit_version),
    )


@router.get("/categories", response_model=list[CategoryOut])
async def list_categories(caps: CapabilitiesDep, settings: SettingsDep) -> list[CategoryOut]:
    rules = await run_in_threadpool(semgrep_rules_status, settings.rules_dir)
    semgrep = caps.semgrep_available and rules["available"]
    items: list[CategoryOut] = []
    for category in REAL_CATEGORIES:
        meta = CATEGORY_META[category]
        detectors = detectors_for(category, bandit=caps.bandit_available, semgrep=semgrep)
        items.append(
            CategoryOut(
                id=category.value,
                label=meta["label"],
                owasp=meta["owasp"],
                description=meta["description"],
                available=bool(detectors),
                detectors=detectors,
            )
        )
    return items


@router.get("/settings", response_model=SettingsOut)
async def show_settings(session_factory: SessionFactoryDep) -> SettingsOut:
    values = await run_in_threadpool(read_settings, session_factory)
    return SettingsOut.model_validate(values)


@router.patch("/settings", response_model=SettingsOut)
async def update_settings(patch: SettingsPatch, session_factory: SessionFactoryDep) -> SettingsOut:
    changes = patch.model_dump(exclude_unset=True)
    if not changes:
        raise ApiError(
            422,
            "validation_error",
            "Empty settings patch",
            "Send at least one of: " + ", ".join(SettingsPatch.model_fields),
        )
    values = await run_in_threadpool(write_settings, session_factory, changes)
    if changes.get("network_enabled") is False:
        # Through the module attribute (R73: system.py may import the kill switch).
        netpolicy.kill_all("disabled", kind="network")
    return SettingsOut.model_validate(values)
