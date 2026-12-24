"""Shared email test vectors: committed key material and a pasted Google Workspace SPF tree."""

import json
from pathlib import Path

from app.email.model import RecordObs

KEYS: dict[str, str] = json.loads(
    (Path(__file__).parents[2] / "fixtures" / "email" / "keys.json").read_text("utf-8")
)


def _spf(name: str, value: str) -> RecordObs:
    return RecordObs("spf", name, "found", "pasted", (value,))


NET = [_spf(f"_n{i}.google.com", "v=spf1 ip4:35.190.247.0/24 ~all") for i in (1, 2, 3)]
GOOGLE = _spf(
    "_spf.google.com",
    "v=spf1 include:_n1.google.com include:_n2.google.com include:_n3.google.com ~all",
)
