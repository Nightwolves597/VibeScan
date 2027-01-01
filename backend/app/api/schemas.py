"""Pydantic models for every request and response body (names and fields fixed by the contract)."""

from datetime import datetime
from typing import Any, Literal

from pydantic import (
    BaseModel,
    ConfigDict,
    Field,
    StrictBool,
    StrictInt,
    StrictStr,
    field_validator,
    model_validator,
)

from app.ai.models import normalize_server
from app.findings.categories import REAL_CATEGORIES
from app.findings.statuses import FINDING_STATUSES as FINDING_STATUSES  # re-export
from app.textcheck import has_forbidden_controls

SEVERITIES = ("critical", "high", "medium", "low", "info")
REAL_CATEGORY_IDS: tuple[str, ...] = tuple(c.value for c in REAL_CATEGORIES)

FindingStatus = Literal[
    "open", "confirmed", "fixed", "false_positive", "accepted_risk", "dismissed"
]
UploadKind = Literal["zip", "tgz", "tar", "single"]
Theme = Literal["system", "light", "dark"]
Glass = Literal["off", "floating", "everywhere"]
AiVerdict = Literal["likely_real", "likely_false_positive", "unsure"]
AiConfidence = Literal["low", "medium", "high"]
AiState = Literal["queued", "running", "done", "skipped", "degraded", "cancelled"]
AiPhase = Literal["ai_warmup", "ai_triage", "ai_review"]
ScannerRunStatus = Literal["ran", "partial", "skipped"]
HookStatusOut = Literal["ok", "failed", "cancelled", "skipped"]
DISPLAY_NAME_MAX = 40
MODEL_NAME_MAX = 200
# Settings fields that PATCH may omit but never null (model_tag and ai_server can be reset).
_NON_NULLABLE_PATCH_FIELDS = (
    "ai_force_cpu",
    "allow_dns_live",
    "ai_time_budget_min",
    "retention_hours",
    "theme",
    "glass",
    "display_name",
    "network_enabled",
)


# --- AI, as nested in scan and finding responses (filled through serializers' loaders) --------


class AiSeverityChangeOut(BaseModel):
    model_config = ConfigDict(
        validate_by_name=True, validate_by_alias=True, serialize_by_alias=True
    )

    from_: str = Field(alias="from")
    to: str
    reason: str


class FindingAiOut(BaseModel):
    verdict: AiVerdict | None
    confidence: AiConfidence | None
    reason: str | None
    explanation: str | None
    fix: str | None
    severity_change: AiSeverityChangeOut | None
    grounding: Literal["grounded", "adjusted"]
    model: str
    model_digest: str
    triage_prompt_version: str | None
    review_prompt_version: str | None
    generated_at: datetime
    carried_from_scan_id: str | None
    stale: bool
    suggestion: bool


class AiOptionsOut(BaseModel):
    triage: bool
    review: bool


class AiTriageCountsOut(BaseModel):
    planned: int
    done: int
    carried: int
    ungrounded: int
    failed: int
    not_reached: int


class AiReviewCountsOut(AiTriageCountsOut):
    suggestions: int


class ScanAiOut(BaseModel):
    state: AiState
    done_count: int
    total: int
    eta_s: int | None
    reason: str | None
    run_id: int | None
    trigger: Literal["scan", "rerun"] | None
    phase: AiPhase | None
    model: str | None
    requested: AiOptionsOut
    triage: AiTriageCountsOut
    review: AiReviewCountsOut
    budget_s: int
    used_s: int
    gen_tok_s: float | None
    started_at: datetime | None
    finished_at: datetime | None


class WaitingForOut(BaseModel):
    kind: str
    scan_id: str | None
    display_name: str | None


class HookDiagOut(BaseModel):
    status: HookStatusOut
    duration_s: float
    error: str | None


# --- system -----------------------------------------------------------------------------------


class OllamaStatusOut(BaseModel):
    reachable: bool
    version: str | None = None
    model: str | None = None
    tok_s: float | None = None
    cpu_only: bool = True
    models: list[str] = Field(default_factory=list)
    version_ok: bool | None = None
    ai_ready: bool = False
    ai_reason: str | None = None
    server: str | None = None  # the OpenAI-style server in use instead of Ollama


class ToolStatusOut(BaseModel):
    available: bool
    version: str | None = None


class SemgrepStatusOut(ToolStatusOut):
    reason: str | None = None
    rules_available: bool | None = None
    rule_count: int | None = None
    rules_fetched_at: str | None = None


class HealthOut(BaseModel):
    status: Literal["ok", "degraded"] = "ok"
    db: bool
    schema_ok: bool
    data_dir: str
    ollama: OllamaStatusOut
    semgrep: SemgrepStatusOut
    bandit: ToolStatusOut


class CategoryOut(BaseModel):
    id: str
    label: str
    owasp: str
    description: str
    available: bool
    detectors: list[str]


class SettingsOut(BaseModel):
    model_tag: str | None
    ai_server: str | None = None
    ai_force_cpu: bool
    allow_dns_live: bool
    ai_time_budget_min: int
    retention_hours: int
    theme: Theme
    glass: Glass
    display_name: str
    network_enabled: bool = True


class SettingsPatch(BaseModel):
    """Any subset of SettingsOut; read it with model_dump(exclude_unset=True)."""

    model_config = ConfigDict(extra="forbid")

    model_tag: str | None = None
    ai_server: str | None = None
    ai_force_cpu: StrictBool | None = None
    allow_dns_live: StrictBool | None = None
    ai_time_budget_min: StrictInt | None = Field(default=None, ge=1, le=120)
    retention_hours: StrictInt | None = Field(default=None, ge=1, le=720)
    theme: Theme | None = None
    glass: Glass | None = None
    display_name: StrictStr | None = None
    network_enabled: StrictBool | None = None

    @field_validator("model_tag")
    @classmethod
    def _clean_model(cls, value: str | None) -> str | None:
        if value is None:
            return None
        if not value.strip() or len(value) > MODEL_NAME_MAX or has_forbidden_controls(value):
            raise ValueError("model_tag must be null or the name of a model")
        return value

    @field_validator("ai_server")
    @classmethod
    def _server_is_local(cls, value: str | None) -> str | None:
        return None if value is None else normalize_server(value)

    @field_validator("display_name")
    @classmethod
    def _clean_display_name(cls, value: str | None) -> str | None:
        if value is None:
            return None
        # Controls are checked before trimming: str.strip() also removes U+0085, U+2028 and the
        # C0 separators, which would let a trailing control slip through the shared name rule.
        if has_forbidden_controls(value):
            raise ValueError("display_name must not contain control or bidi characters")
        value = value.strip()
        if len(value) > DISPLAY_NAME_MAX:
            raise ValueError(f"display_name must be at most {DISPLAY_NAME_MAX} characters")
        return value

    @model_validator(mode="after")
    def _only_model_tag_is_nullable(self) -> "SettingsPatch":
        for name in _NON_NULLABLE_PATCH_FIELDS:
            if name in self.model_fields_set and getattr(self, name) is None:
                raise ValueError(f"{name} must not be null")
        return self


# --- uploads and scans -------------------------------------------------------------------------


class SkippedOut(BaseModel):
    name: str
    reason: str


class UploadOut(BaseModel):
    upload_id: str
    display_name: str
    size_bytes: int
    sha256: str
    kind: UploadKind
    entry_count: int
    declared_bytes: int
    skipped: list[SkippedOut]
    nested_archives: list[str]


class AiOptionsIn(BaseModel):
    triage: StrictBool = False
    review: StrictBool = False


class ScanCreateIn(BaseModel):
    upload_id: str
    mode: Literal["full", "targeted"]
    categories: list[str] = Field(default_factory=list)
    ai: AiOptionsIn = Field(default_factory=AiOptionsIn)
    project_id: str | None = Field(default=None, min_length=1, max_length=64)

    @model_validator(mode="after")
    def _targeted_needs_known_categories(self) -> "ScanCreateIn":
        # Full mode accepts categories as-is and the server ignores them.
        if self.mode != "targeted":
            return self
        if not self.categories:
            raise ValueError("categories is required when mode is targeted")
        unknown = [c for c in self.categories if c not in REAL_CATEGORY_IDS]
        if unknown:
            raise ValueError(f"unknown categories: {', '.join(unknown)}")
        return self


class ScanCreatedOut(BaseModel):
    scan_id: str


class ScanEventOut(BaseModel):
    ts: datetime
    phase: str
    level: str
    message: str
    progress_pct: int | None
    type: str | None = None
    finding_id: int | None = None
    title: str | None = None
    severity: str | None = None
    file: str | None = None
    line: int | None = None


# --- M3 route intelligence (spec §9.2) ---------------------------------------------------------


class RoutesSummaryOut(BaseModel):
    status: str
    reason: str | None = None
    total: int = 0
    apps: int = 0
    by_framework: dict[str, int] = {}
    auth: dict[str, int] = {}
    unprotected_mutating: int = 0
    sensitive_unlimited: int = 0
    unsupported: list[str] = []
    truncated: bool = False


class ScanOut(BaseModel):
    id: str
    upload_id: str | None
    display_name: str | None
    mode: str
    categories: list[str]
    status: str
    phase: str
    progress_pct: int
    created_at: datetime
    started_at: datetime | None
    finished_at: datetime | None
    error: str | None
    summary: dict[str, Any] | None
    coverage: dict[str, str] | None
    events: list[ScanEventOut]
    project_id: str | None
    project_name: str | None
    ai: ScanAiOut | None = None
    waiting_for: WaitingForOut | None = None
    code_available: bool = True
    # Scan kinds (R63): code scans have no target and no kind block; a non-code scan carries its
    # public target and the block under its own kind's key (the other one is null).
    kind: str = "code"
    target: dict[str, Any] | None = None
    network: dict[str, Any] | None = None
    email: dict[str, Any] | None = None
    # M3: `summary.routes` of a code scan; null for non-code scans and scans from before M3.
    routes: RoutesSummaryOut | None = None


class ScansListOut(BaseModel):
    items: list[ScanOut]


BULK_DELETE_MAX = 500


class ScansDeleteIn(BaseModel):
    """Body of POST /api/scans/delete (R48)."""

    model_config = ConfigDict(extra="forbid")

    ids: list[StrictStr] = Field(max_length=BULK_DELETE_MAX)

    @field_validator("ids")
    @classmethod
    def _sane_ids(cls, value: list[str]) -> list[str]:
        if any(not 1 <= len(i) <= 64 for i in value):
            raise ValueError("every id must be 1 to 64 characters")
        return value


class ScansDeletedOut(BaseModel):
    deleted: int
    not_found: list[str]


# --- findings ----------------------------------------------------------------------------------


class FindingOut(BaseModel):
    id: int
    scan_id: str
    category: str
    title: str
    severity: str
    severity_static: str | None
    severity_ai: str | None
    confidence: str
    cwe: str | None
    owasp: str | None
    file: str | None
    line_start: int | None
    line_end: int | None
    snippet: str
    context: list[str]
    evidence: dict[str, Any]
    remediation: str
    source_tool: str
    rule_id: str
    ai_verdict: str | None
    grounded: bool | None
    status: str
    note: str | None
    status_changed_at: datetime | None
    resolved_at: datetime | None
    ai: FindingAiOut | None = None


class FindingsPage(BaseModel):
    total: int
    items: list[FindingOut]


class FindingPatchIn(BaseModel):
    status: FindingStatus
    note: str | None = Field(default=None, max_length=4000)


# --- projects ----------------------------------------------------------------------------------

PROJECT_NAME_MAX = 80


class ProjectOut(BaseModel):
    id: str
    name: str
    created_at: datetime
    scan_count: int
    latest_scan_id: str | None
    latest_status: str | None
    latest_grade: str | None
    grades: list[str | None]
    first_grade: str | None
    last_scanned_at: datetime | None
    open_count: int


class ProjectsListOut(BaseModel):
    items: list[ProjectOut]


class ProjectDetailOut(ProjectOut):
    scans: list[ScanOut]


class ProjectPatchIn(BaseModel):
    model_config = ConfigDict(extra="forbid")

    name: str

    @field_validator("name")
    @classmethod
    def _valid_name(cls, value: str) -> str:
        # Controls are checked before trimming: str.strip() also removes U+0085, U+2028 and the
        # C0 separators, which would let a trailing control slip through the shared name rule.
        if has_forbidden_controls(value):
            raise ValueError("name must not contain control or bidirectional characters")
        value = value.strip()
        if not 1 <= len(value) <= PROJECT_NAME_MAX:
            raise ValueError(f"name must be 1 to {PROJECT_NAME_MAX} characters")
        return value


class ProjectMergeIn(BaseModel):
    model_config = ConfigDict(extra="forbid")

    from_: str = Field(alias="from", min_length=1, max_length=64)


# --- stats -------------------------------------------------------------------------------------


class SeverityCountsOut(BaseModel):
    critical: int
    high: int
    medium: int
    low: int
    info: int


class TopRuleOut(BaseModel):
    rule_id: str
    scanner: str
    count: int
    title: str
    sample_finding_id: int | None = None


class ProjectsSummaryOut(BaseModel):
    count: int
    best_grade: str | None
    worst_grade: str | None


class StatsOverviewOut(BaseModel):
    has_scans: bool
    open_by_severity: SeverityCountsOut
    fixed_last_7_days: int
    top_rules: list[TopRuleOut]
    projects: ProjectsSummaryOut


# --- diagnostics and errors --------------------------------------------------------------------


class FileOut(BaseModel):
    rel_path: str
    language: str | None
    size_bytes: int
    line_count: int
    skipped_reason: str | None


class ScannerStatsOut(BaseModel):
    model_config = ConfigDict(extra="allow")  # M2's superset keys (jobs, rules, ...) pass through

    returncode: int | None
    duration_s: float
    timed_out: bool
    killed_for_memory: bool
    errors: list[str]
    status: ScannerRunStatus | None = None
    skip_code: str | None = None
    files_scanned: int | None = None


class DiagnosticsOut(BaseModel):
    files: list[FileOut]
    events: list[ScanEventOut]
    scanner: dict[str, ScannerStatsOut]
    hooks: dict[str, HookDiagOut] = Field(default_factory=dict)
    extra: dict[str, Any] = Field(default_factory=dict)  # other diagnostics keys (R63)


class ErrorDetail(BaseModel):
    code: str
    message: str
    hint: str


class ErrorEnvelope(BaseModel):
    error: ErrorDetail
