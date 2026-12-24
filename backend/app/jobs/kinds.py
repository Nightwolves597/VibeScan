"""Scan-kind registry: the non-code scan kinds behind `POST /api/scans` (contract R59).

A kind owns its request validation (`validate_payload`, which writes nothing and returns a
`ScanPlan`), its job and the shape of its results block; the create endpoint owns the
transaction that stores the scan row and its attestation. Code scans are built in and never
registered here. Never imports `app.api`.
"""

from collections.abc import Awaitable, Callable, Mapping
from dataclasses import dataclass
from typing import Any

from sqlalchemy.orm import Session, sessionmaker

from app.config import Settings
from app.jobs import hooks
from app.jobs.events import EgressRow
from app.jobs.hooks import JobFn


@dataclass(frozen=True)
class CreateContext:
    session_factory: sessionmaker[Session]
    settings: Settings
    app_settings: dict[str, Any]  # read_settings(sf) at request time


@dataclass(frozen=True)
class AttestationRecord:
    """What the attestations row stores (R54); `owned` is always True when stored."""

    target: str
    retyped: bool | None
    confirmed_public: bool | None
    text_version: str


@dataclass(frozen=True)
class ScanPlan:
    """Returned by `validate_payload`: everything the create endpoint stores."""

    mode: str  # scans.mode: "network" | "email"
    categories: list[str]  # scans.categories_json
    target: dict[str, Any]  # scans.target_json; "label" is clamped on insert (clamp_label)
    attestation: AttestationRecord
    egress: tuple[EgressRow, ...] = ()  # API-time lookups, stored as egress events (R72)


# May raise ApiError; a coroutine function is awaited on the loop, a plain one runs in a thread.
ValidatePayload = (
    Callable[[CreateContext, Mapping[str, Any]], ScanPlan]
    | Callable[[CreateContext, Mapping[str, Any]], Awaitable[ScanPlan]]
)
ResultShape = Callable[[Mapping[str, Any]], dict[str, Any] | None]  # stored summary -> block
PublicTarget = Callable[[Mapping[str, Any]], dict[str, Any]]  # target_json -> ScanOut.target


@dataclass(frozen=True)
class ScanKindSpec:
    kind: str
    job_kind: str  # f"{kind}_scan"
    validate_payload: ValidatePayload
    result_shape: ResultShape
    public_target: PublicTarget


NONCODE_KINDS = ("network", "email")  # SCAN_KINDS minus "code"
LABEL_MAX = 120


def clamp_label(kind: str, label: object) -> str:
    """The stored target label, never an error (R94).

    A non-string or empty label becomes `"<Kind> check"`; one over LABEL_MAX characters is cut
    to its first LABEL_MAX - 1 characters plus "…".
    """
    if not isinstance(label, str) or not label:
        return f"{kind.capitalize()} check"
    if len(label) > LABEL_MAX:
        return label[: LABEL_MAX - 1] + "…"
    return label


_kinds: dict[str, ScanKindSpec] = {}  # insertion order = registration order


def register_scan_kind(
    kind: str,
    *,
    validate_payload: ValidatePayload,
    start_job: JobFn,
    result_shape: ResultShape,
    public_target: PublicTarget | None = None,
) -> ScanKindSpec:
    """Register a non-code kind and its scan-owning job kind `f"{kind}_scan"`.

    Re-registering replaces the kind and keeps its position; a kind outside `NONCODE_KINDS`
    raises `ValueError`.
    """
    if kind not in NONCODE_KINDS:
        raise ValueError(f"scan kind {kind!r} cannot be registered; use one of {NONCODE_KINDS}")
    spec = ScanKindSpec(
        kind=kind,
        job_kind=f"{kind}_scan",
        validate_payload=validate_payload,
        result_shape=result_shape,
        public_target=public_target or dict,
    )
    hooks.register_job_kind(spec.job_kind, start_job, owns_scan=True)
    _kinds[kind] = spec
    return spec


def scan_kind(kind: str) -> ScanKindSpec | None:
    return _kinds.get(kind)


def scan_kinds() -> list[str]:
    """Registered non-code kinds, in registration order."""
    return list(_kinds)


def clear_scan_kinds() -> None:
    """Tests only: forget every registered kind (`hooks.clear_hooks` forgets their job kinds)."""
    _kinds.clear()
