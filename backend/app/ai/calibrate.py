"""Stored model speeds and the in-app calibration job (one warm-up-shaped call, timed)."""

from __future__ import annotations

import asyncio
import logging
from collections.abc import Mapping
from datetime import UTC, datetime

from sqlalchemy.orm import Session, sessionmaker

from app.ai import models
from app.ai.budget import (
    DEFAULT_SPEEDS,
    Speeds,
    ema,
    for_model,
    measured_speeds,
    review_num_predict,
)
from app.ai.client import AiCallError, AiCancelled, AiTimeouts, OllamaClient, build_chat_body
from app.ai.prompts import new_nonce, render_warmup
from app.ai.schemas import REVIEW_GRAMMAR, OutputInvalid, parse_review
from app.db.settings_store import read_settings, write_settings
from app.jobs.hooks import JobContext

log = logging.getLogger("vibescan.ai.calibrate")

TIMEOUTS = AiTimeouts()
READY_TIMEOUT_S = 3.0
last_error: str | None = None  # why the last calibration job wrote nothing; process lifetime


def make_client(url: str, server: str | None = None) -> OllamaClient:
    return models.connect(url, server, timeouts=TIMEOUTS)


def _speed(value: object) -> float | None:
    ok = isinstance(value, int | float) and not isinstance(value, bool) and value > 0
    return float(value) if ok else None  # type: ignore[arg-type]


def stored_speeds(values: Mapping[str, object], model: str) -> tuple[Speeds, bool]:
    """The stored pair when it was measured on ``model``, else the defaults (not calibrated)."""
    if values.get("calibrated_model_tag") == model:
        gen, prefill = _speed(values.get("gen_tok_s")), _speed(values.get("prefill_tok_s"))
        if gen is not None and prefill is not None:
            return Speeds(gen, prefill), True
    return for_model(DEFAULT_SPEEDS, model), False


def fold_speeds(
    sf: sessionmaker[Session], model: str, digest: str | None, measured: Speeds
) -> None:
    """EMA into the stored pair on the same model; replace it (and the tag) on another."""
    values = read_settings(sf)
    speeds, calibrated = stored_speeds(values, model)
    if calibrated:
        update: dict[str, object] = {
            "gen_tok_s": ema(speeds.gen_tok_s, measured.gen_tok_s),
            "prefill_tok_s": ema(speeds.prefill_tok_s, measured.prefill_tok_s),
        }
        if digest is not None:
            update["model_digest"] = digest
    else:
        update = {
            "gen_tok_s": measured.gen_tok_s,
            "prefill_tok_s": measured.prefill_tok_s,
            "calibrated_model_tag": model,
            "model_digest": digest,
        }
    write_settings(sf, update)


def write_calibration(
    sf: sessionmaker[Session], model: str, digest: str | None, speeds: Speeds
) -> None:
    """Explicit calibration: replace the pair and stamp ``calibrated_at``."""
    stamp = datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")
    write_settings(
        sf,
        {
            "gen_tok_s": speeds.gen_tok_s,
            "prefill_tok_s": speeds.prefill_tok_s,
            "calibrated_at": stamp,
            "calibrated_model_tag": model,
            "model_digest": digest,
        },
    )


class _NoTiming(Exception):
    """The reply carried no usable timing stats."""


async def _loaded_models(client: OllamaClient) -> set[str]:
    try:
        return {str(m.get("name") or m.get("model")) for m in await client.ps()}
    except AiCallError:
        return set()


async def _measure(client: OllamaClient, jctx: JobContext, model: str, force_cpu: bool) -> Speeds:
    rendered = render_warmup(new_nonce())
    body = build_chat_body(
        model,
        rendered.system,
        rendered.user,
        fmt=REVIEW_GRAMMAR,
        num_predict=review_num_predict(1, 1),
        num_thread=models.num_thread(),
        force_cpu=force_cpu,
    )
    result = await client.chat(body, cancel=jctx.cancel, warmup=True)
    parse_review(result.content, refs=[1], extras_cap=2)
    speeds = measured_speeds(
        result.prompt_eval_count,
        result.prompt_eval_duration,
        result.eval_count,
        result.eval_duration,
    )
    if speeds is None:
        raise _NoTiming()
    return speeds


async def run_calibrate_job(key: str, jctx: JobContext) -> None:
    """Measure the stored model once and store its speeds; failures set ``last_error``."""
    global last_error
    last_error = None
    values = read_settings(jctx.session_factory)
    client = make_client(jctx.settings.ollama_url, models.server_of(values))
    unload_model: str | None = None
    try:
        try:
            async with asyncio.timeout(READY_TIMEOUT_S):
                ready = await models.check_ready(client, _tag(values))
        except TimeoutError:
            last_error = "ollama_unreachable"
            return
        if not ready.ready or ready.model is None:
            last_error = ready.reason or "ollama_unreachable"
            return
        model = ready.model
        loaded = await _loaded_models(client)
        if not ready.fits_ram(loaded, force_cpu=values.get("ai_force_cpu") is not False):
            last_error = "low_memory"
            return
        unload_model = model
        force_cpu = values.get("ai_force_cpu") is not False
        speeds = await _measure(client, jctx, model, force_cpu)
        write_calibration(jctx.session_factory, model, ready.digest, speeds)
    except _NoTiming:
        last_error = "no_timing"
    except AiCancelled:
        last_error = "cancelled"
    except (AiCallError, OutputInvalid) as exc:
        last_error = exc.outcome
    except Exception:
        log.exception("calibration job failed")
        last_error = "internal_error"
    finally:
        try:
            if unload_model is not None:
                await client.unload(unload_model)
        finally:
            await client.aclose()


def _tag(values: Mapping[str, object]) -> str | None:
    tag = values.get("model_tag")
    return tag if isinstance(tag, str) else None
