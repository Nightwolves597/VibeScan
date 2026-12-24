"""SQLAlchemy 2.1 ORM models. Datetimes are stored as naive UTC and come back tz-aware UTC."""

from datetime import UTC, datetime

from sqlalchemy import DateTime, ForeignKey, Index, String, UniqueConstraint
from sqlalchemy.engine import Dialect
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column, validates
from sqlalchemy.types import TypeDecorator

AI_OPTIONS_OFF = '{"triage": false, "review": false}'
CODE_KIND = "code"
SCAN_KINDS = ("code", "network", "email")  # validated in code, not by a DDL CHECK (R53)


def utcnow() -> datetime:
    return datetime.now(UTC)


class UTCDateTime(TypeDecorator[datetime]):
    """SQLite has no tz support: write naive UTC, read tz-aware UTC."""

    impl = DateTime
    cache_ok = True

    def process_bind_param(self, value: datetime | None, dialect: Dialect) -> datetime | None:
        if value is None:
            return None
        if value.tzinfo is not None:
            value = value.astimezone(UTC).replace(tzinfo=None)
        return value

    def process_result_value(self, value: datetime | None, dialect: Dialect) -> datetime | None:
        if value is None:
            return None
        return value.replace(tzinfo=UTC)


class Base(DeclarativeBase):
    type_annotation_map = {datetime: UTCDateTime}


class Setting(Base):
    __tablename__ = "settings"

    key: Mapped[str] = mapped_column(primary_key=True)
    value_json: Mapped[str]
    updated_at: Mapped[datetime] = mapped_column(default=utcnow)


class Upload(Base):
    __tablename__ = "uploads"

    id: Mapped[str] = mapped_column(primary_key=True)
    display_name: Mapped[str]
    size_bytes: Mapped[int]
    sha256: Mapped[str]
    kind: Mapped[str]
    status: Mapped[str]
    reject_reason: Mapped[str | None]
    entry_count: Mapped[int] = mapped_column(default=0)
    declared_bytes: Mapped[int] = mapped_column(default=0)
    skipped_json: Mapped[str] = mapped_column(default="[]")
    stored_path: Mapped[str | None]
    created_at: Mapped[datetime] = mapped_column(default=utcnow)


class Project(Base):
    __tablename__ = "projects"

    id: Mapped[str] = mapped_column(primary_key=True)
    # NOCASE folds ASCII only; callers match through app.projects.keys (casefold) in Python.
    name: Mapped[str] = mapped_column(String(collation="NOCASE"), unique=True)
    created_at: Mapped[datetime] = mapped_column(default=utcnow)


class ProjectAlias(Base):
    __tablename__ = "project_aliases"

    alias_name: Mapped[str] = mapped_column(String(collation="NOCASE"), primary_key=True)
    project_id: Mapped[str] = mapped_column(ForeignKey("projects.id"))


class Scan(Base):
    __tablename__ = "scans"
    __table_args__ = (Index("ix_scans_kind_created", "kind", "created_at"),)

    id: Mapped[str] = mapped_column(primary_key=True)
    upload_id: Mapped[str | None] = mapped_column(ForeignKey("uploads.id", ondelete="SET NULL"))
    mode: Mapped[str]
    categories_json: Mapped[str] = mapped_column(default="[]")
    status: Mapped[str] = mapped_column(default="queued")
    phase: Mapped[str] = mapped_column(default="queued")
    progress_pct: Mapped[int] = mapped_column(default=0)
    workspace_path: Mapped[str | None]
    model_tag: Mapped[str | None]
    capabilities_json: Mapped[str] = mapped_column(default="{}")
    routes_json: Mapped[str] = mapped_column(default="[]")
    ai_stats_json: Mapped[str] = mapped_column(default="{}")
    network_json: Mapped[str] = mapped_column(default="{}")
    summary_json: Mapped[str] = mapped_column(default="{}")
    error_text: Mapped[str | None]
    created_at: Mapped[datetime] = mapped_column(default=utcnow)
    started_at: Mapped[datetime | None]
    finished_at: Mapped[datetime | None]
    project_id: Mapped[str | None] = mapped_column(ForeignKey("projects.id"), index=True)
    diagnostics_json: Mapped[str] = mapped_column(default="{}", server_default="{}")
    ai_options_json: Mapped[str] = mapped_column(
        default=AI_OPTIONS_OFF, server_default=AI_OPTIONS_OFF
    )
    kind: Mapped[str] = mapped_column(default=CODE_KIND, server_default=CODE_KIND)
    target_json: Mapped[str] = mapped_column(default="{}", server_default="{}")

    @validates("kind")
    def _valid_kind(self, _key: str, value: str) -> str:
        if value not in SCAN_KINDS:
            raise ValueError(f"unknown scan kind {value!r}")
        return value


class Attestation(Base):
    """One ownership statement per non-code scan, deleted with its scan (R54, R55)."""

    __tablename__ = "attestations"
    __table_args__ = (
        UniqueConstraint("scan_id", name="uq_attestations_scan"),
        Index("ix_attestations_kind_target", "kind", "target", "created_at"),
    )

    id: Mapped[int] = mapped_column(primary_key=True, autoincrement=True)
    scan_id: Mapped[str] = mapped_column(ForeignKey("scans.id", ondelete="CASCADE"))
    kind: Mapped[str]  # network | email
    target: Mapped[str]  # network: target_key; email: domains joined by ","
    owned: Mapped[bool]  # always True when stored (R56)
    retyped: Mapped[bool | None]  # True: retyped and equal; None: not required (R58)
    confirmed_public: Mapped[bool | None]  # network: bool; email: None
    text_version: Mapped[str]  # "net-v1" | "email-v1"
    created_at: Mapped[datetime] = mapped_column(default=utcnow)


class ScanFile(Base):
    __tablename__ = "scan_files"

    id: Mapped[int] = mapped_column(primary_key=True, autoincrement=True)
    scan_id: Mapped[str] = mapped_column(ForeignKey("scans.id", ondelete="CASCADE"), index=True)
    rel_path: Mapped[str]
    language: Mapped[str | None]
    framework_hints: Mapped[str] = mapped_column(default="[]")
    size_bytes: Mapped[int]
    line_count: Mapped[int]
    skipped_reason: Mapped[str | None]


class Finding(Base):
    __tablename__ = "findings"
    __table_args__ = (
        UniqueConstraint("scan_id", "fingerprint", name="uq_findings_scan_fingerprint"),
        Index("ix_findings_scan_sev", "scan_id", "severity"),
        Index("ix_findings_scan_cat", "scan_id", "category"),
    )

    id: Mapped[int] = mapped_column(primary_key=True, autoincrement=True)
    scan_id: Mapped[str] = mapped_column(ForeignKey("scans.id", ondelete="CASCADE"), index=True)
    fingerprint: Mapped[str]
    category: Mapped[str]
    title: Mapped[str]
    severity: Mapped[str]
    severity_static: Mapped[str | None]
    severity_ai: Mapped[str | None]
    confidence: Mapped[str]
    cwe: Mapped[str | None]
    owasp: Mapped[str | None]
    file: Mapped[str | None]
    line_start: Mapped[int | None]
    line_end: Mapped[int | None]
    snippet: Mapped[str] = mapped_column(default="")
    context_json: Mapped[str] = mapped_column(default="[]")
    evidence_json: Mapped[str] = mapped_column(default="{}")
    remediation: Mapped[str] = mapped_column(default="")
    source_tool: Mapped[str]
    rule_id: Mapped[str]
    ai_verdict: Mapped[str | None]
    ai_json: Mapped[str | None]
    grounded: Mapped[bool | None]
    status: Mapped[str] = mapped_column(default="open")
    note: Mapped[str | None]
    created_at: Mapped[datetime] = mapped_column(default=utcnow)
    status_changed_at: Mapped[datetime | None]
    resolved_at: Mapped[datetime | None]


class ScanEvent(Base):
    __tablename__ = "scan_events"
    __table_args__ = (Index("ix_scan_events_scan_type_id", "scan_id", "type", "id"),)

    id: Mapped[int] = mapped_column(primary_key=True, autoincrement=True)
    scan_id: Mapped[str] = mapped_column(ForeignKey("scans.id", ondelete="CASCADE"), index=True)
    ts: Mapped[datetime] = mapped_column(default=utcnow)
    phase: Mapped[str]
    level: Mapped[str] = mapped_column(default="info")
    message: Mapped[str]
    progress_pct: Mapped[int | None]
    type: Mapped[str | None]
    finding_id: Mapped[int | None]
    severity: Mapped[str | None]
    file: Mapped[str | None]
    line: Mapped[int | None]


class AiRun(Base):
    __tablename__ = "ai_runs"
    __table_args__ = (Index("ix_ai_runs_scan", "scan_id", "id"),)

    id: Mapped[int] = mapped_column(primary_key=True, autoincrement=True)
    scan_id: Mapped[str] = mapped_column(ForeignKey("scans.id", ondelete="CASCADE"))
    trigger: Mapped[str]  # scan | rerun
    status: Mapped[str]  # queued | running | done | skipped | degraded | cancelled
    reason: Mapped[str | None]
    phase: Mapped[str | None]  # ai_warmup | ai_triage | ai_review
    requested_json: Mapped[str] = mapped_column(default="{}")
    force: Mapped[bool] = mapped_column(default=False)
    model: Mapped[str | None]
    model_digest: Mapped[str | None]
    ollama_version: Mapped[str | None]
    budget_s: Mapped[int]
    used_s: Mapped[float] = mapped_column(default=0.0)
    eta_s: Mapped[int | None]
    gen_tok_s: Mapped[float | None]
    prefill_tok_s: Mapped[float | None]
    tokens_prompt: Mapped[int] = mapped_column(default=0)
    tokens_eval: Mapped[int] = mapped_column(default=0)
    calls_ok: Mapped[int] = mapped_column(default=0)
    calls_failed: Mapped[int] = mapped_column(default=0)
    counts_json: Mapped[str] = mapped_column(default="{}")
    error_text: Mapped[str | None]
    created_at: Mapped[datetime] = mapped_column(default=utcnow)
    started_at: Mapped[datetime | None]
    finished_at: Mapped[datetime | None]


class FindingAi(Base):
    __tablename__ = "finding_ai"
    __table_args__ = (Index("ix_finding_ai_scan", "scan_id"),)

    finding_id: Mapped[int] = mapped_column(
        ForeignKey("findings.id", ondelete="CASCADE"), primary_key=True, autoincrement=False
    )
    scan_id: Mapped[str] = mapped_column(ForeignKey("scans.id", ondelete="CASCADE"))
    run_id: Mapped[int | None] = mapped_column(ForeignKey("ai_runs.id", ondelete="SET NULL"))
    verdict: Mapped[str | None]  # likely_real | likely_false_positive | unsure
    confidence: Mapped[str | None]  # low | medium | high
    verdict_reason: Mapped[str | None]
    explanation: Mapped[str | None]
    fix: Mapped[str | None]
    severity_from: Mapped[str | None]
    severity_to: Mapped[str | None]
    severity_reason: Mapped[str | None]
    grounding: Mapped[str]  # grounded | adjusted
    model: Mapped[str]
    model_digest: Mapped[str]
    triage_prompt_version: Mapped[str | None]
    review_prompt_version: Mapped[str | None]
    triage_input_sha: Mapped[str | None]
    review_input_sha: Mapped[str | None]
    carried_from_scan_id: Mapped[str | None]
    generated_at: Mapped[datetime] = mapped_column(default=utcnow)


class AiCall(Base):
    __tablename__ = "ai_calls"
    __table_args__ = (Index("ix_ai_calls_run", "run_id"), Index("ix_ai_calls_scan", "scan_id"))

    id: Mapped[int] = mapped_column(primary_key=True, autoincrement=True)
    run_id: Mapped[int] = mapped_column(ForeignKey("ai_runs.id", ondelete="CASCADE"))
    scan_id: Mapped[str] = mapped_column(ForeignKey("scans.id", ondelete="CASCADE"))
    kind: Mapped[str]  # warmup | triage | review
    attempt: Mapped[int] = mapped_column(default=1)
    finding_ids_json: Mapped[str] = mapped_column(default="[]")
    file: Mapped[str | None]
    line_start: Mapped[int | None]
    line_end: Mapped[int | None]
    prompt_text: Mapped[str]
    response_text: Mapped[str]
    prompt_tokens: Mapped[int | None]
    eval_tokens: Mapped[int | None]
    duration_ms: Mapped[int | None]
    done_reason: Mapped[str | None]
    outcome: Mapped[str]
    created_at: Mapped[datetime] = mapped_column(default=utcnow)
