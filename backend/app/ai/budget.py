"""Time budget, call estimates, EMA speeds and ETA for the AI run (pure, no I/O)."""

from __future__ import annotations

import math
import time
from collections.abc import Callable, Iterable, Mapping
from dataclasses import dataclass
from typing import Literal

BASE_CALL_S = 20.0
EMA_ALPHA = 0.3
HARD_STOP_GRACE_S = 60.0
WARMUP_NUM_PREDICT = 64
TRIAGE_PROMPT_TOKENS_EST = 1200

TRIAGE_BATCH = {"qwen2.5-coder:7b": 4, "qwen2.5-coder:1.5b": 5}


@dataclass(frozen=True)
class Speeds:
    gen_tok_s: float
    prefill_tok_s: float


DEFAULT_SPEEDS = {
    "qwen2.5-coder:7b": Speeds(4.0, 40.0),
    "qwen2.5-coder:1.5b": Speeds(12.0, 120.0),
}


def for_model[T](table: Mapping[str, T], model: str) -> T:
    """The entry tuned for ``model``; any other model gets the 7B one, whose prompts are short
    enough for the small context windows many local AI apps start with."""
    return table.get(model, table["qwen2.5-coder:7b"])


def est_s(prompt_tokens: int, num_predict: int, speeds: Speeds) -> float:
    return BASE_CALL_S + prompt_tokens / speeds.prefill_tok_s + num_predict / speeds.gen_tok_s


# Output caps (R47). A verbose small model writes indented JSON with every string at its grammar
# maxLength: a triage item then takes ~150-170 tokens (155-164 measured on qwen2.5-coder:1.5b),
# a review note ~230-260 and an extra finding ~310-350. Each allowance adds ~30% on top. The
# estimates (``est_s``) plan for the full cap, so ETAs and budget checks stay conservative.
TRIAGE_BASE_TOKENS = 80
TRIAGE_ITEM_TOKENS = 220
REVIEW_BASE_TOKENS = 120
REVIEW_NOTE_TOKENS = 300
REVIEW_EXTRA_TOKENS = 400
SINGLE_ITEM_BOOST = 1.5  # one more try for a single item that still ends "length"


def triage_num_predict(n: int) -> int:
    return TRIAGE_BASE_TOKENS + TRIAGE_ITEM_TOKENS * n


def review_num_predict(refs: int, extras_allowed: int) -> int:
    return REVIEW_BASE_TOKENS + REVIEW_NOTE_TOKENS * refs + REVIEW_EXTRA_TOKENS * extras_allowed


def boosted(num_predict: int) -> int:
    return math.ceil(num_predict * SINGLE_ITEM_BOOST)


def ema(old: float | None, new: float, alpha: float = EMA_ALPHA) -> float:
    if old is None:
        return new
    return alpha * new + (1 - alpha) * old


def _positive(value: float | int | None) -> bool:
    return value is not None and value > 0


def measured_speeds(
    prompt_eval_count: int | None,
    prompt_eval_duration: int | None,
    eval_count: int | None,
    eval_duration: int | None,
) -> Speeds | None:
    """Tokens per second from Ollama's counts and nanosecond durations."""
    if not all(
        _positive(v) for v in (prompt_eval_count, prompt_eval_duration, eval_count, eval_duration)
    ):
        return None
    assert prompt_eval_count and prompt_eval_duration and eval_count and eval_duration
    return Speeds(
        gen_tok_s=eval_count / (eval_duration / 1e9),
        prefill_tok_s=prompt_eval_count / (prompt_eval_duration / 1e9),
    )


@dataclass
class PlannedUnit:
    kind: Literal["triage", "review"]
    priority: int
    est_s: float
    payload: object


def order_plan(units: Iterable[PlannedUnit]) -> list[PlannedUnit]:
    """Stable sort by priority (1 first); equal priorities keep their input order."""
    return sorted(units, key=lambda u: u.priority)


class Budget:
    def __init__(self, budget_s: float, *, clock: Callable[[], float] = time.monotonic) -> None:
        self.budget_s = budget_s
        self._clock = clock
        self.started = clock()
        self.slowdown = 1.0

    def used(self) -> float:
        return self._clock() - self.started

    def fits(self, est: float) -> bool:
        return self.used() + est <= self.budget_s

    def hard_remaining(self) -> float:
        return max(0.0, self.budget_s + HARD_STOP_GRACE_S - self.used())

    def record(self, actual_s: float, estimated_s: float) -> None:
        if estimated_s <= 0:
            return
        self.slowdown = ema(self.slowdown, actual_s / estimated_s)

    def eta(self, remaining_est: Iterable[float]) -> int:
        projected = self.slowdown * sum(remaining_est)
        seconds = min(self.budget_s - self.used(), projected)
        # round away float noise (1.3 * 20 = 26.000000000000004) before ceil
        return max(0, math.ceil(round(seconds, 6)))


def findings_estimate(budget_min: int, speeds: Speeds, *, model: str) -> int:
    b = for_model(TRIAGE_BATCH, model)
    per = est_s(TRIAGE_PROMPT_TOKENS_EST, triage_num_predict(b), speeds)
    return math.floor(budget_min * 60 / per) * b
