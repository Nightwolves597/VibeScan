"""Getting a usable JSON answer out of models that were not forced to write one.

Ollama's ``format`` guarantees the shape. Other servers and models may think out loud first, wrap
the JSON in a code fence, add a key or write ``Likely real`` for ``likely_real``. Nothing here
invents an answer: what is still wrong afterwards fails validation like any other reply.
"""

from __future__ import annotations

import json
import re
from typing import Any

_THOUGHTS = re.compile(r"<think(ing)?>.*?</think(ing)?>", re.DOTALL | re.IGNORECASE)
_DECODER = json.JSONDecoder()
MAX_TRIES = 200


def extract_json(content: str) -> dict | None:
    """The first JSON object in [content] that is not part of the model's thinking."""
    text = _THOUGHTS.sub("", content)
    # A template may open the thinking itself, which leaves only the closing tag.
    text = re.split(r"</think(?:ing)?>", text, flags=re.IGNORECASE)[-1]
    start = text.find("{")
    for _ in range(MAX_TRIES):
        if start < 0:
            return None
        try:
            doc, _end = _DECODER.raw_decode(text, start)
        except (ValueError, RecursionError):
            doc = None
        if isinstance(doc, dict):
            return doc
        start = text.find("{", start + 1)
    return None


def _choice(value: Any, allowed: list[str]) -> Any:
    if isinstance(value, str):
        wanted = re.sub(r"[\s-]+", "_", value.strip().lower())
        return next((a for a in allowed if a.lower() == wanted), value)
    # "keep" changes nothing, so it is the safe meaning of silence.
    return "keep" if value is None and "keep" in allowed else value


def coerce(value: Any, schema: dict) -> Any:
    """[value] nudged into [schema]: unknown keys dropped, empty text and lists filled in."""
    kind = schema.get("type")
    if "enum" in schema:
        return _choice(value, schema["enum"])
    if kind == "object" and isinstance(value, dict):
        fixed = {key: coerce(value.get(key), sub) for key, sub in schema["properties"].items()}
        return {k: v for k, v in fixed.items() if v is not None}
    if kind == "array":
        if value is None:
            return []
        if isinstance(value, dict):
            value = [value]  # one item, without the list around it
        if isinstance(value, list):
            return [coerce(v, schema["items"]) for v in value[: schema.get("maxItems")]]
    if kind == "string":
        if value is None:
            return ""
        if isinstance(value, list) and all(isinstance(v, str) for v in value):
            value = "\n".join(value)
        return value[: schema.get("maxLength")] if isinstance(value, str) else value
    if kind == "integer" and isinstance(value, str):
        digits = re.search(r"\d+", value)
        return int(digits.group()[:9]) if digits else value
    return value
