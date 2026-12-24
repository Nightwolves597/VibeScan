"""Request and response models of the email kind and its endpoints (spec §10, R61).

Lane-owned, not in `api/schemas.py`. `pasted` has no length limit here: the kind checks it by
hand so an over-long paste gets `paste_too_large` instead of a generic validation error.
"""

from datetime import datetime
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field, StrictStr

DeclaredType = Literal["spf", "dmarc", "mx", "mta_sts", "tls_rpt", "bimi"]


class EmailTargetIn(BaseModel):
    model_config = ConfigDict(extra="forbid")

    domains: list[StrictStr] = Field(min_length=1, max_length=5)
    mode: Literal["pasted", "live"]
    pasted: StrictStr | None = None
    declared_absent: dict[StrictStr, list[DeclaredType]] = Field(default_factory=dict)
    selectors: list[StrictStr] = Field(default_factory=list, max_length=10)
    source_scan_id: StrictStr | None = Field(default=None, min_length=1, max_length=64)


class EmailCreateIn(BaseModel):
    model_config = ConfigDict(extra="forbid")

    kind: Literal["email"]
    target: EmailTargetIn
    attestation: dict[str, Any]


class EmailPreviewIn(BaseModel):
    model_config = ConfigDict(extra="forbid")

    domains: list[StrictStr] = Field(min_length=1, max_length=5)
    pasted: StrictStr


class PreviewRecordOut(BaseModel):
    model_config = ConfigDict(extra="forbid")

    type: str
    name: str
    state: str
    source: str
    selector: str | None
    raw_preview: str


class PreviewDomainOut(BaseModel):
    model_config = ConfigDict(extra="forbid")

    domain: str
    records: list[PreviewRecordOut]
    not_provided: list[str]
    selectors_from_headers: list[str]


class EmailPreviewOut(BaseModel):
    model_config = ConfigDict(extra="forbid")

    domains: list[PreviewDomainOut]
    unattributed: int
    unrecognised_lines: int
    warnings: list[str]


class EmailLimitsOut(BaseModel):
    model_config = ConfigDict(extra="forbid")

    max_domains: int
    max_queries: int
    wall_s: float
    max_paste_chars: int


class EmailStatusOut(BaseModel):
    model_config = ConfigDict(extra="forbid")

    live_allowed: bool
    resolvers: list[str]
    resolver_error: str | None
    limits: EmailLimitsOut


class EmailCheckOut(BaseModel):
    """The latest email scan of one domain; `coverage` is `summary.coverage.email_auth`."""

    model_config = ConfigDict(extra="forbid")

    domain: str
    scan_id: str
    status: str
    mode: str
    finished_at: datetime | None
    grade: str | None
    coverage: str | None
    counts: dict[str, int]


class EmailChecksOut(BaseModel):
    model_config = ConfigDict(extra="forbid")

    items: list[EmailCheckOut]
