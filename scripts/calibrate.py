#!/usr/bin/env python3
# scripts/calibrate.py
"""Calibrate the pulled model on CPU and record tokens per second. Standard library only.

Usage: calibrate.py [--url http://127.0.0.1:11434] --model <tag> [--data-dir PATH]
                    [--timeout SECONDS]

Sends one non-streaming POST /api/chat shaped like the backend's warm-up call: the review prompt
over the committed calibration fixture, the production review grammar as `format`, num_gpu 0 and
num_predict 820. Checks the reply parses as JSON matching that grammar, prints
`GEN_TOK_S=<float> PREFILL_TOK_S=<float>` and writes <data-dir>/settings.seed.json (merged into
any existing file, with the model digest from /api/tags when Ollama reports one). The backend
imports that seed on start: whole while no model is chosen, later only a newer calibration.

Exit codes: 0 ok, 2 Ollama unreachable, 3 the reply was unusable (not JSON, schema mismatch,
Ollama error, HTTP error, or no timing information).
"""

from __future__ import annotations

import argparse
import datetime as dt
import json
import os
import secrets
import sys
import urllib.error
import urllib.request
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
DEFAULT_URL = "http://127.0.0.1:11434"
GRAMMAR_PATH = REPO_ROOT / "backend/app/ai/schemas/review_out.json"
PROMPT_DIR = REPO_ROOT / "backend/app/ai/prompts"
NUM_PREDICT = 820  # budget.review_num_predict(1, 1)
# Mirrors app.ai.prompts.render_warmup (one REF over the committed fixture); a test pins equality.
CALIBRATION_PATH = "calibration_chunk.py"
CALIBRATION_REF = "REF 1: SQL built from strings (B608, CWE-89) at lines 10-11"
CALIBRATION_CATEGORIES = (
    "- injection: SQL, NoSQL, command and template injection from request data reaching a query "
    "or shell."
)
REVIEW_CLOSING = (
    "`notes` one per REF; `findings` only for clear issues not listed above; `[]` is valid."
)
# Every call goes to 127.0.0.1 / localhost: an empty ProxyHandler bypasses system, registry and
# environment proxies (HTTP_PROXY and friends), which would otherwise swallow loopback traffic.
_OPENER = urllib.request.build_opener(urllib.request.ProxyHandler({}))
SEED_FIELDS = ("model_tag", "gen_tok_s", "prefill_tok_s", "calibrated_at", "model_digest")


class CalibrationError(Exception):
    """Ollama answered but the reply cannot be used."""


class OllamaUnreachable(Exception):
    """No Ollama answered at the given URL."""


def default_data_dir() -> Path:
    override = os.environ.get("VIBESCAN_DATA_DIR")
    return Path(override) if override else REPO_ROOT / "data"


def now_iso() -> str:
    return dt.datetime.now(dt.UTC).strftime("%Y-%m-%dT%H:%M:%SZ")


def physical_cores() -> int:
    try:
        import psutil  # optional: present in the backend venv, absent in a bare interpreter
    except ImportError:
        return os.cpu_count() or 1
    return psutil.cpu_count(logical=False) or os.cpu_count() or 1


def _read_text(path: Path) -> str:
    # Same normalisation as the backend: a CRLF checkout renders the same prompt as an LF one.
    return path.read_bytes().replace(b"\r\n", b"\n").decode("utf-8")


def load_grammar() -> dict:
    return json.loads(GRAMMAR_PATH.read_text(encoding="utf-8"))


def render_prompt(nonce: str) -> tuple[str, str]:
    """(system, user) of the backend's warm-up prompt; the fixture is plain ASCII."""
    system = _read_text(PROMPT_DIR / "system.md").format_map({"nonce": nonce}).strip()
    lines = _read_text(PROMPT_DIR / "calibration_chunk.py.txt").splitlines()
    numbered = "\n".join(f"{n:04d}| {text}" for n, text in enumerate(lines, start=1))
    user = _read_text(PROMPT_DIR / "review.md").format_map(
        {
            "categories": CALIBRATION_CATEGORIES,
            "path": CALIBRATION_PATH,
            "first": 1,
            "last": len(lines),
            "language": "python",
            "hints": "none",
            "refs": CALIBRATION_REF,
            "already": "none",
            "code": f"<<<CODE {nonce}\n{numbered}\n>>>END {nonce}",
            "closing": REVIEW_CLOSING,
        }
    )
    return system, user.rstrip("\n")


def build_request(
    model: str, *, num_thread: int, nonce: str, num_predict: int = NUM_PREDICT
) -> dict:
    system, user = render_prompt(nonce)
    return {
        "model": model,
        "stream": False,
        "format": load_grammar(),
        "keep_alive": 0,
        "messages": [
            {"role": "system", "content": system},
            {"role": "user", "content": user},
        ],
        "options": {
            "temperature": 0,
            "seed": 42,
            "num_ctx": 8192,
            "num_predict": num_predict,
            "num_thread": num_thread,
            "num_gpu": 0,
        },
    }


_JSON_TYPES: dict[str, tuple[type, ...]] = {
    "object": (dict,),
    "array": (list,),
    "string": (str,),
    "integer": (int,),
}


def _schema_problem(value: object, schema: dict, where: str) -> str | None:
    """The first way ``value`` breaks ``schema`` (type/required/properties/items/enum), or None."""
    kind = schema.get("type")
    if kind is not None:
        ok = isinstance(value, _JSON_TYPES.get(kind, (object,)))
        if isinstance(value, bool) and kind != "boolean":
            ok = False
        if not ok:
            return f"{where} is not {kind}"
    if "enum" in schema and value not in schema["enum"]:
        return f"{where} is not one of {schema['enum']}"
    if isinstance(value, dict):
        for key in schema.get("required", []):
            if key not in value:
                return f"{where}.{key} is missing"
        for key, sub in schema.get("properties", {}).items():
            if key in value:
                problem = _schema_problem(value[key], sub, f"{where}.{key}")
                if problem:
                    return problem
    if isinstance(value, list) and isinstance(schema.get("items"), dict):
        for index, item in enumerate(value):
            problem = _schema_problem(item, schema["items"], f"{where}[{index}]")
            if problem:
                return problem
    return None


def validate_reply(answer: object) -> None:
    """Raise CalibrationError unless ``answer`` matches the review grammar."""
    problem = _schema_problem(answer, load_grammar(), "reply")
    if problem:
        raise CalibrationError(f"model reply does not match the schema: {problem}")


def model_digest(url: str, model: str) -> str | None:
    """The model's digest from GET /api/tags, or None (never raises)."""
    try:
        # Loopback URL chosen by the caller.
        with _OPENER.open(f"{url}/api/tags", timeout=10) as resp:
            doc = json.loads(resp.read())
        for entry in doc.get("models") or []:
            if isinstance(entry, dict) and model in (entry.get("name"), entry.get("model")):
                digest = entry.get("digest")
                return digest if isinstance(digest, str) and digest else None
    except Exception:
        return None
    return None


def tokens_per_second(count: object, duration_ns: object) -> float:
    if isinstance(count, bool) or isinstance(duration_ns, bool):
        return 0.0
    if not isinstance(count, int | float) or not isinstance(duration_ns, int | float):
        return 0.0
    if count <= 0 or duration_ns <= 0:
        return 0.0
    return round(count / (duration_ns / 1e9), 2)


def calibrate(url: str, model: str, *, timeout: float, num_predict: int = NUM_PREDICT) -> dict:
    digest = model_digest(url, model)  # before the timed call, which stays the last request
    request = build_request(
        model,
        num_thread=max(1, physical_cores() - 1),
        nonce=secrets.token_hex(8),
        num_predict=num_predict,
    )
    payload = json.dumps(request).encode()
    req = urllib.request.Request(
        f"{url}/api/chat",
        data=payload,
        headers={"Content-Type": "application/json"},
        method="POST",
    )
    try:
        # Loopback URL chosen by the caller.
        with _OPENER.open(req, timeout=timeout) as resp:
            raw = resp.read()
    except urllib.error.HTTPError as exc:
        detail = exc.read().decode("utf-8", errors="replace")[:300]
        raise CalibrationError(f"HTTP {exc.code} from /api/chat: {detail}") from exc
    except (urllib.error.URLError, OSError, TimeoutError) as exc:
        raise OllamaUnreachable(f"cannot reach Ollama at {url}: {exc}") from exc
    try:
        doc = json.loads(raw)
    except json.JSONDecodeError as exc:
        raise CalibrationError("response from /api/chat is not JSON") from exc
    if not isinstance(doc, dict):
        raise CalibrationError("response from /api/chat is not a JSON object")
    if "error" in doc:
        raise CalibrationError(str(doc["error"]))
    message = doc.get("message") or {}
    content = message.get("content", "") if isinstance(message, dict) else ""
    try:
        answer = json.loads(content)
    except (json.JSONDecodeError, TypeError) as exc:
        raise CalibrationError(f"model reply is not valid JSON: {str(content)[:120]!r}") from exc
    validate_reply(answer)
    gen = tokens_per_second(doc.get("eval_count"), doc.get("eval_duration"))
    prefill = tokens_per_second(doc.get("prompt_eval_count"), doc.get("prompt_eval_duration"))
    if gen <= 0.0:
        raise CalibrationError(
            "response carried no usable timing (eval_count/eval_duration); is the model loaded?"
        )
    return {
        "model_tag": model,
        "gen_tok_s": gen,
        "prefill_tok_s": prefill,
        "done_reason": doc.get("done_reason"),
        "calibrated_at": now_iso(),
        "model_digest": digest,
    }


def write_seed(data_dir: Path, result: dict) -> Path:
    data_dir.mkdir(parents=True, exist_ok=True)
    path = data_dir / "settings.seed.json"
    existing: dict = {}
    if path.exists():
        try:
            loaded = json.loads(path.read_text(encoding="utf-8"))
            if isinstance(loaded, dict):
                existing = loaded
        except (json.JSONDecodeError, OSError):
            existing = {}
    existing.update({key: result[key] for key in SEED_FIELDS if key in result})
    tmp = path.with_name(path.name + ".tmp")
    tmp.write_text(json.dumps(existing, indent=2) + "\n", encoding="utf-8")
    os.replace(tmp, path)
    return path


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Calibrate the VibeScan model on CPU (stdlib only)."
    )
    parser.add_argument("--url", default=DEFAULT_URL)
    parser.add_argument(
        "--model", required=True, help="model tag reported by pull_model.py (MODEL=<tag>)"
    )
    parser.add_argument(
        "--data-dir",
        type=Path,
        default=None,
        help="defaults to $VIBESCAN_DATA_DIR or <repo>/data",
    )
    parser.add_argument(
        "--timeout",
        type=float,
        default=600.0,
        help="seconds to wait for the reply (first CPU load is slow)",
    )
    args = parser.parse_args(argv)
    data_dir = args.data_dir or default_data_dir()
    print(
        f"[calibrate] asking {args.model} for a structured review on CPU (num_gpu=0) ...",
        flush=True,
    )
    # A small model on CPU sometimes runs past the token budget and its JSON is cut off; each
    # retry uses a fresh prompt nonce and a larger budget. Only the timing feeds the settings.
    result = None
    budgets = (NUM_PREDICT, NUM_PREDICT * 2, NUM_PREDICT * 3)
    for attempt, budget in enumerate(budgets, start=1):
        try:
            result = calibrate(
                args.url.rstrip("/"), args.model, timeout=args.timeout, num_predict=budget
            )
            break
        except OllamaUnreachable as exc:
            print(f"ERROR: {exc}", file=sys.stderr, flush=True)
            return 2
        except CalibrationError as exc:
            if attempt == len(budgets):
                print(
                    f"ERROR: calibration of {args.model} failed: {exc}",
                    file=sys.stderr,
                    flush=True,
                )
                return 3
            print(
                f"[calibrate] attempt {attempt} failed ({exc}); retrying with a larger budget",
                flush=True,
            )
    assert result is not None
    path = write_seed(data_dir, result)
    print(f"GEN_TOK_S={result['gen_tok_s']} PREFILL_TOK_S={result['prefill_tok_s']}", flush=True)
    print(f"[calibrate] wrote {path}", flush=True)
    return 0


if __name__ == "__main__":
    sys.exit(main())
