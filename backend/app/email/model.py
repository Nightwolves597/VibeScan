"""Shared shapes of the email module (spec §5.0): observations, issues, limits, clean_text.

Everything here is pure. A `RecordObs` is one observation of one DNS name and record type,
whether pasted or looked up live; an `Issue` is what a check module emits and `rules.py`
later turns into a finding draft.
"""

from collections.abc import Iterable, Mapping
from dataclasses import dataclass
from typing import Literal

from app.textcheck import FORBIDDEN_CONTROLS

RecordType = Literal["spf", "dmarc", "dkim", "mx", "mta_sts", "mta_sts_policy", "tls_rpt", "bimi"]
RECORD_TYPES: tuple[RecordType, ...] = (
    "spf",
    "dmarc",
    "dkim",
    "mx",
    "mta_sts",
    "mta_sts_policy",
    "tls_rpt",
    "bimi",
)
CORE_RECORDS: tuple[RecordType, ...] = ("spf", "dmarc", "dkim")

RecordState = Literal[
    "found", "missing", "not_provided", "lookup_failed", "unverified", "truncated", "refused"
]
Source = Literal["pasted", "dig", "nslookup", "powershell", "header", "declared_absent", "live"]

# Text limits (spec §5, §5.9).
MAX_PASTE_CHARS = 65_536
MAX_LINES = 500
MAX_RECORDS = 50
MAX_VALUE_CHARS = 4096
MAX_TERMS = 64
RAW_SUMMARY_MAX = 2048
SNIPPET_MAX = 400
PARAM_MAX = 120

REPLACEMENT = "�"


def clean_text(text: str, limit: int) -> str:
    """Cap `text` at `limit` code points and replace forbidden controls (except a tab)."""
    head = text[: max(limit, 0)]
    return FORBIDDEN_CONTROLS.sub(lambda m: m.group() if m.group() == "\t" else REPLACEMENT, head)


def _owner(name: str) -> str:
    text = name.lower()
    return text[:-1] if text.endswith(".") else text


@dataclass(frozen=True)
class RecordObs:
    """One observation of one DNS name and type.

    `name` is the absolute owner name, lower-case, without a trailing dot. `values` holds the
    TXT strings already joined per RR (MX as `"pref host"`). `query` is `{rcode, ms, resolver}`
    for a live lookup only.
    """

    type: RecordType
    name: str
    state: RecordState
    source: Source
    values: tuple[str, ...] = ()
    selector: str | None = None
    note: str | None = None
    query: Mapping[str, object] | None = None


@dataclass(frozen=True)
class Issue:
    """One problem found in one record; `rule` is the short id without `vibescan.email.`.

    `terms` are the record's term texts that caused the issue (the card highlights them).
    """

    rule: str
    domain: str
    record: RecordType
    name: str
    params: Mapping[str, str]
    raw: str
    source: Source = "pasted"
    state: RecordState = "found"
    selector: str | None = None
    terms: tuple[str, ...] = ()


type _Key = tuple[str, str, str | None]


class Observations:
    """The table of observations a check reads; the last one per (type, name, selector) wins."""

    def __init__(self, records: Iterable[RecordObs]) -> None:
        self._records: dict[_Key, RecordObs] = {}
        for rec in records:
            self._records[(rec.type, _owner(rec.name), rec.selector)] = rec

    def get(self, rtype: RecordType, name: str, selector: str | None = None) -> RecordObs | None:
        return self._records.get((rtype, _owner(name), selector))

    def of_type(self, rtype: RecordType, domain: str) -> list[RecordObs]:
        """Observations of `rtype` whose owner is `domain` or a name under it, in order."""
        base = _owner(domain)
        return [
            rec
            for (kind, owner, _), rec in self._records.items()
            if kind == rtype and (owner == base or owner.endswith("." + base))
        ]

    def all(self) -> list[RecordObs]:
        return list(self._records.values())

    def with_records(self, records: Iterable[RecordObs]) -> "Observations":
        return Observations([*self._records.values(), *records])
