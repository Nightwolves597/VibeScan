"""Settings table (key -> JSON value) with defaults, plus the one-time calibration seed import."""

import json
import logging
from datetime import UTC, datetime
from pathlib import Path

from sqlalchemy import select
from sqlalchemy.orm import Session, sessionmaker

from app.capabilities import ALLOWED_MODELS
from app.db.models import Setting, utcnow

logger = logging.getLogger("vibescan.settings")

SETTINGS_DEFAULTS: dict[str, object] = {
    "model_tag": None,
    "ai_server": None,  # None: Ollama; else the address of an OpenAI-style server on this PC
    "ai_force_cpu": True,
    "allow_dns_live": False,
    "ai_time_budget_min": 10,
    "retention_hours": 24,
    "theme": "system",
    "glass": "floating",
    "display_name": "",
    "network_enabled": True,
    "network_allowlist": [],  # stored, not in SettingsOut; written only by M5 (R79)
}
SEED_KEYS = ("model_tag", "gen_tok_s", "prefill_tok_s")
CALIBRATION_KEYS = (
    "gen_tok_s",
    "prefill_tok_s",
    "calibrated_at",
    "calibrated_model_tag",
    "model_digest",
)

_INVALID = object()


def read_settings(session_factory: sessionmaker[Session]) -> dict[str, object]:
    values: dict[str, object] = dict(SETTINGS_DEFAULTS)
    with session_factory() as session:
        for row in session.scalars(select(Setting)):
            try:
                values[row.key] = json.loads(row.value_json)
            except ValueError:
                logger.warning("Ignoring unreadable setting %r", row.key)
    return values


def write_settings(
    session_factory: sessionmaker[Session], values: dict[str, object]
) -> dict[str, object]:
    now = utcnow()
    with session_factory() as session:
        for key, value in values.items():
            encoded = json.dumps(value)
            row = session.get(Setting, key)
            if row is None:
                session.add(Setting(key=key, value_json=encoded, updated_at=now))
            else:
                row.value_json = encoded
                row.updated_at = now
        session.commit()
    return read_settings(session_factory)


def _seed_value(key: str, value: object) -> object:
    if key == "model_tag":
        if value is None or (isinstance(value, str) and value in ALLOWED_MODELS):
            return value
        return _INVALID
    if isinstance(value, bool) or not isinstance(value, int | float):
        return _INVALID
    return float(value)


def _parse_iso(value: object) -> datetime | None:
    """An ISO-8601 timestamp (``Z`` or offset; naive counts as UTC), else None."""
    if not isinstance(value, str):
        return None
    try:
        parsed = datetime.fromisoformat(value)
    except ValueError:
        return None
    return parsed if parsed.tzinfo else parsed.replace(tzinfo=UTC)


def _seed_model(value: object) -> str | None:
    return value if isinstance(value, str) and value in ALLOWED_MODELS else None


def _seed_digest(value: object) -> str | None:
    return value if isinstance(value, str) and value else None


def _read_seed(seed_path: Path) -> dict | None:
    try:
        data = json.loads(seed_path.read_text(encoding="utf-8"))
    except FileNotFoundError:
        return None
    except (OSError, ValueError, RecursionError) as exc:
        logger.warning("Ignoring unreadable %s (%s)", seed_path, exc)
        return None
    if not isinstance(data, dict):
        logger.warning("Ignoring %s: expected a JSON object", seed_path)
        return None
    return data


def _first_import(data: dict) -> dict[str, object]:
    values: dict[str, object] = {}
    for key in SEED_KEYS:
        if key in data:
            value = _seed_value(key, data[key])
            if value is _INVALID:
                logger.warning("Ignoring seed key %r with unexpected value %r", key, data[key])
            else:
                values[key] = value
    if _parse_iso(data.get("calibrated_at")) is not None:
        values["calibrated_at"] = data["calibrated_at"]
    if (tag := _seed_model(data.get("model_tag"))) is not None:
        values["calibrated_model_tag"] = tag
    if (digest := _seed_digest(data.get("model_digest"))) is not None:
        values["model_digest"] = digest
    return values


def _refresh_import(data: dict, stored_at: object) -> dict[str, object]:
    """The calibration pair of a seed newer than the stored one; never ``model_tag``."""
    seed_at = _parse_iso(data.get("calibrated_at"))
    if seed_at is None:
        return {}
    stored = _parse_iso(stored_at)
    if stored is not None and seed_at <= stored:
        return {}
    speeds = {key: _seed_value(key, data.get(key)) for key in ("gen_tok_s", "prefill_tok_s")}
    tag = _seed_model(data.get("calibrated_model_tag", data.get("model_tag")))
    if _INVALID in speeds.values() or tag is None:
        return {}
    return {
        **speeds,
        "calibrated_at": data["calibrated_at"],
        "calibrated_model_tag": tag,
        "model_digest": _seed_digest(data.get("model_digest")),
    }


def seed_settings_if_empty(session_factory: sessionmaker[Session], seed_path: Path) -> bool:
    """Import calibrate.py's seed; True if anything was written.

    With no ``model_tag`` row the seed is imported whole. Once a model is chosen only the
    calibration pair is refreshed, and only from a seed whose ``calibrated_at`` is newer.
    """
    with session_factory() as session:
        tag_row = session.get(Setting, "model_tag")
        stored_at = session.get(Setting, "calibrated_at")
        stored_at_json = stored_at.value_json if stored_at is not None else None
    data = _read_seed(seed_path)
    if data is None:
        return False
    if tag_row is None:
        values = _first_import(data)
    else:
        try:
            stored_value = json.loads(stored_at_json) if stored_at_json is not None else None
        except ValueError:
            stored_value = None
        values = _refresh_import(data, stored_value)
    if not values:
        return False
    write_settings(session_factory, values)
    logger.info("Imported %s from %s", ", ".join(values), seed_path)
    return True
