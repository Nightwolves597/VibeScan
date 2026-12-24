"""Scan pipeline: extract, inventory, bandit, semgrep, analyzers, summary.

Synchronous; runs in a worker thread."""

import json
import logging
import re
import sys
from dataclasses import dataclass, field, replace
from pathlib import Path

from sqlalchemy import delete, select

from app.analyzers import limits as analyzer_limits
from app.analyzers.run import AnalyzerPhase, exception_name, run_analyzer_phase, skipped_phase
from app.capabilities import Capabilities, load_capabilities
from app.config import Settings
from app.db.models import CODE_KIND, Finding, Scan, ScanFile, Upload, utcnow
from app.findings.carry_forward import AnalyzerRecheck, carry_forward
from app.findings.categories import CATEGORY_META, Category
from app.findings.coverage import COVERAGE_REASON_CODES as COVERAGE_REASON_CODES
from app.findings.coverage import ScannerOutcome, compute_coverage, compute_languages, covers
from app.findings.normalize import (
    MAX_FINDINGS_PER_SCAN,
    normalize_bandit,
    normalize_semgrep,
    relative_file,
)
from app.findings.schema import FindingDraft
from app.findings.scoring import compute_summary
from app.findings.semgrep_map import EMPTY_OVERRIDES, OVERRIDES_FILE, Overrides, load_overrides
from app.findings.statuses import count_by_status
from app.findings.store import persist_drafts
from app.intake.extract import BombDetected, extract
from app.intake.inventory import build_inventory
from app.intake.limits import limits_from_settings
from app.intake.prewalk import UploadRejected, prewalk
from app.intake.quarantine import quarantine_scanner_configs
from app.intake.workspace import Workspace, create_workspace, make_readonly, remove_tree
from app.jobs import hooks
from app.jobs.cancel import SHUTDOWN, CancelToken, ScanCancelled
from app.jobs.events import ProgressBand, ScanEvents
from app.jobs.progress_plan import (
    ANALYZERS_BAND,
    EXTRACT_BAND,
    INVENTORY_BAND,
    SCANNER_SPAN,
    SUMMARY_STEPS,
    plan_scanner_bands,
    tick_fraction,
)
from app.scanners.bandit_runner import BANDIT_CATEGORY_TESTS, run_bandit
from app.scanners.parsers import parse_bandit_output
from app.scanners.semgrep_rules import RuleSet, load_ruleset
from app.scanners.semgrep_runner import (
    MAX_SEMGREP_JSON_BYTES,
    load_output,
    run_semgrep,
    semgrep_jobs,
    write_semgrepignore,
)

log = logging.getLogger("vibescan.pipeline")

MAX_BANDIT_JSON_BYTES = 64 * 1024 * 1024
CHECK_EVERY = 200  # items between cancel checks in the normalise and persist loops
RUN_AGAIN_HINT = "Upload the project again and start a new scan."
INTERRUPTED_TEXT = (
    "The server stopped while this scan was running. Upload the project again and run a new scan."
)
_FINISHED = ("done", "failed", "cancelled")
RULES_MISSING_MESSAGE = (
    "Semgrep's rule packs are missing. Run setup again while online to download them."
)
RULES_MISSING_ERROR = "semgrep: rule packs are missing; run setup again while online"
SEMGREP_LANGUAGE_NAMES = (
    ("javascript", "JavaScript"),
    ("typescript", "TypeScript"),
    ("php", "PHP"),
    ("go", "Go"),
    ("ruby", "Ruby"),
    ("java", "Java"),
)
FILES_TIMED_OUT_MIN, FILES_TIMED_OUT_SHARE = 3, 0.02
WARNINGS_MAX = 50
SEMGREP_ERRORS_MAX = 10  # distinct level=error messages kept in the diagnostics
_SEMGREP_REASONS_FOR_LANGUAGES = ("semgrep_unavailable", "rules_missing", "no_output")
_FILE_LIMIT_TYPES = ("Timeout", "OutOfMemory")
ANALYZER_ERROR_MAX = 300


class ScanVanished(Exception):
    """The scan row was deleted while the pipeline was working on it: stop quietly."""


class ScanFailed(Exception):
    def __init__(self, message: str, hint: str = RUN_AGAIN_HINT) -> None:
        super().__init__(message)
        self.message = message
        self.hint = hint


def emit(
    session_factory,
    scan_id: str,
    phase: str,
    message: str,
    *,
    level: str = "info",
    progress_pct: int | None = None,
) -> None:
    ScanEvents(session_factory, scan_id).log(phase, message, level=level, pct=progress_pct)


def meta_drafts(quarantined: list[str], nested_archives: list[str]) -> list[FindingDraft]:
    drafts: list[FindingDraft] = []
    for rel in quarantined:
        drafts.append(
            FindingDraft(
                category=str(Category.meta),
                title="Upload contains a scanner suppression config",
                severity="info",
                confidence="high",
                cwe=None,
                owasp=None,
                file=rel,
                line_start=None,
                line_end=None,
                snippet="",
                context=[],
                evidence={"tool": "vibescan", "kind": "quarantined_scanner_config", "path": rel},
                remediation=(
                    "The file was renamed to *.vibescan-quarantined so it cannot hide findings. "
                    "Check why the project ships scanner suppression settings."
                ),
                source_tool="analyzer",
                rule_id="vibescan.meta.scanner_config",
            )
        )
    for name in nested_archives:
        drafts.append(
            FindingDraft(
                category=str(Category.payload_svg),
                title="Nested archive was not opened",
                severity="info",
                confidence="high",
                cwe=None,
                owasp=CATEGORY_META[Category.payload_svg]["owasp"],
                file=name,
                line_start=None,
                line_end=None,
                snippet="",
                context=[],
                evidence={"tool": "vibescan", "kind": "nested_archive", "path": name},
                remediation=(
                    "Archives inside the upload are never extracted. Unpack it yourself and scan "
                    "its contents separately if it is part of the project."
                ),
                source_tool="analyzer",
                rule_id="vibescan.meta.nested_archive",
            )
        )
    return drafts


def _done_message(summary: dict) -> str:
    grade = f"grade {summary['grade']}" if summary["grade"] else "no grade (nothing was scanned)"
    return f"Scan complete: {summary['total']} finding(s), {grade}"


def _run_hooks(sf, scan_id: str, settings: Settings, cancel: CancelToken, caps: Capabilities):
    """After-summary hooks. The scan is already `done`: nothing here can change its outcome."""
    try:
        ctx = hooks.build_context(sf, scan_id, settings, cancel, capabilities=caps)
        if ctx is None:
            return  # the scan was deleted meanwhile
        hooks.run_after_summary_sync(ctx)
    except Exception:
        log.exception("scan %s: after-summary hooks failed", scan_id)


def _check_cancel(cancel: CancelToken) -> None:
    if cancel.is_set():
        raise ScanCancelled()


def _src_pattern(base: str) -> re.Pattern[str]:
    """`base` in any separator spelling, then either a relative remainder or a path boundary."""
    parts = [re.escape(part) for part in re.split(r"[\\/]+", base)]
    return re.compile(
        r"(?<![\w.~-])"
        + r"[\\/]+".join(parts)
        + r"(?:[\\/]+(?P<rest>[^\s:'\"<>|*?]*)|(?![\w.~-]))",
        re.IGNORECASE if sys.platform == "win32" else 0,
    )


def relativise_error(text: str, src: Path) -> str:
    """Drop the workspace's `src` prefix from paths inside an error message.

    Whatever separator the scanner printed (`\\` on Windows), the remainder is reported with
    `/`, matching the posix paths used for findings; a bare `src` path becomes `.`.
    """

    def _strip(match: re.Match[str]) -> str:
        return (match.group("rest") or "").replace("\\", "/") or "."

    for base in {str(src), str(src.resolve())}:
        text = _src_pattern(base).sub(_strip, text)
    return text


@dataclass
class BanditPhase:
    drafts: list[FindingDraft]
    diag: dict  # spec 5.7 Bandit keys, see _bandit_diag
    outcome: ScannerOutcome
    scanned: set[str]  # rel paths handed to Bandit (readable *.py) when it started, else set()
    # Files in `scanned` Bandit reported an error for (could not parse): not re-checked (R44).
    unchecked: set[str] = field(default_factory=set)


def _bandit_diag(
    *,
    returncode: int | None,
    duration_s: float,
    timed_out: bool,
    killed_for_memory: bool,
    errors: list[str],
    status: str,
    skip_code: str | None,
    files_scanned: int,
) -> dict:
    return {
        "returncode": returncode,
        "duration_s": duration_s,
        "timed_out": timed_out,
        "killed_for_memory": killed_for_memory,
        "errors": errors,
        "status": status,
        "skip_code": skip_code,
        "files_scanned": files_scanned,
    }


@dataclass(frozen=True)
class _BanditSkip:
    code: str  # one of COVERAGE_REASON_CODES
    message: str
    level: str
    errors: list[str]


def _bandit_test_ids(selected: list[str] | None) -> list[str] | None:
    if selected is None:
        return None
    return sorted({t for c in selected for t in BANDIT_CATEGORY_TESTS.get(c, [])})


def _bandit_skip(
    caps: Capabilities, selected: list[str] | None, python_count: int, python_skipped: int
) -> _BanditSkip | None:
    """Why Bandit will not start for this scan (today's skip codes), or None when it will."""
    if selected is not None and not _bandit_test_ids(selected):
        return _BanditSkip(
            "no_detector",
            "Bandit skipped: the selected categories have no Bandit tests",
            "info",
            [],
        )
    if not caps.bandit_available:
        return _BanditSkip(
            "scanner_unavailable",
            "Bandit is not available on this machine; run setup again to restore it. "
            "Bandit-covered categories are marked skipped.",
            "warn",
            ["bandit: unavailable on this machine"],
        )
    if python_count == 0 and python_skipped:
        reason = (
            f"all {python_skipped} Python file(s) were skipped (too large, binary or "
            "unreadable), so Bandit had nothing to scan"
        )
        return _BanditSkip(
            "all_files_skipped", f"Bandit skipped: {reason}", "warn", [f"bandit: {reason}"]
        )
    if python_count == 0:
        return _BanditSkip(
            "no_python_files",
            "No Python files in the upload; Bandit has nothing to scan",
            "info",
            [],
        )
    return None


def _phase_extract(
    sf,
    scan_id: str,
    events: ScanEvents,
    settings: Settings,
    upload_kind: str,
    stored_path: str | None,
    display_name: str | None,
) -> tuple[Workspace, list[str], list[str]]:
    events.log("extract", "Extracting archive", pct=EXTRACT_BAND[0])
    if not stored_path or not Path(stored_path).is_file():
        raise ScanFailed("The uploaded archive is no longer available.")
    archive = Path(stored_path)
    limits = limits_from_settings(settings)
    pre = prewalk(archive, upload_kind, limits, filename=display_name)  # type: ignore[arg-type]
    ws = create_workspace(settings.ws_dir)
    try:
        stats = extract(archive, upload_kind, pre, ws.src, limits)  # type: ignore[arg-type]
        quarantined = quarantine_scanner_configs(ws.src)  # before make_readonly: it renames
        make_readonly(ws.src)
    except Exception:
        try:
            remove_tree(ws.root)  # nothing half-built survives; Scan.workspace_path stays None
        except Exception:
            # a cleanup failure must never hide the original extraction error
            log.exception("scan %s: could not remove half-built workspace %s", scan_id, ws.root)
        raise
    try:
        archive.unlink(missing_ok=True)
    except OSError:
        log.warning("scan %s: could not delete archive %s", scan_id, archive, exc_info=True)
    with sf() as s:
        scan = s.get(Scan, scan_id)
        if scan is None:
            try:
                remove_tree(ws.root)  # nothing references this workspace any more
            except Exception:
                log.exception("scan %s: could not remove orphaned workspace %s", scan_id, ws.root)
            raise ScanVanished()
        scan.workspace_path = str(ws.root)
        if scan.upload_id:
            upload = s.get(Upload, scan.upload_id)
            if upload is not None:
                upload.stored_path = None
        s.commit()
    note = f" ({len(quarantined)} scanner config file(s) quarantined)" if quarantined else ""
    events.log(
        "extract",
        f"Extracted {stats.files_written} file(s), {stats.bytes_written:,} bytes{note}",
        pct=EXTRACT_BAND[1],
    )
    return ws, quarantined, list(pre.nested_archives)


def _phase_inventory(sf, scan_id: str, events: ScanEvents, ws: Workspace) -> list:
    events.log("inventory", "Building file inventory", pct=INVENTORY_BAND[0])
    files = build_inventory(ws.src)
    with sf() as s:
        for fi in files:
            s.add(
                ScanFile(
                    scan_id=scan_id,
                    rel_path=fi.rel_path,
                    language=fi.language,
                    framework_hints=json.dumps(fi.framework_hints),
                    size_bytes=fi.size_bytes,
                    line_count=fi.line_count,
                    skipped_reason=fi.skipped_reason,
                )
            )
        s.commit()
    skipped = sum(1 for fi in files if fi.skipped_reason)
    events.log(
        "inventory", f"Inventoried {len(files)} file(s), {skipped} skipped", pct=INVENTORY_BAND[1]
    )
    return files


def _phase_bandit(
    sf,
    scan_id: str,
    events: ScanEvents,
    ws: Workspace,
    settings: Settings,
    cancel: CancelToken,
    caps: Capabilities,
    selected: list[str] | None,
    py_readable: list[str],
    python_skipped: int,
    band: ProgressBand | None,
    est_s: float,
    skip_pct: int = SCANNER_SPAN[1],
) -> BanditPhase:
    """Run (or skip) Bandit, store its diagnostics and findings, announce them."""
    python_count = len(py_readable)
    applicable = python_count > 0
    skip = _bandit_skip(caps, selected, python_count, python_skipped)
    if skip is not None:
        diag = _bandit_diag(
            returncode=None,
            duration_s=0.0,
            timed_out=False,
            killed_for_memory=False,
            errors=skip.errors,
            status="skipped",
            skip_code=skip.code,
            files_scanned=0,
        )
        outcome = ScannerOutcome("skipped", skip.code, applicable, caps.bandit_available)
        events.log("bandit", skip.message, level=skip.level, pct=skip_pct)
        result = BanditPhase([], diag, outcome, set())
        _store_bandit(sf, scan_id, events, result, cancel)
        return result
    test_ids = _bandit_test_ids(selected)
    scanned = set(py_readable)
    events.log("bandit", "Running Bandit", pct=band.lo if band else SCANNER_SPAN[0])
    on_tick = (lambda t: band.at(tick_fraction(t, est_s))) if band else None
    proc, out = run_bandit(ws, settings, cancel, test_ids, on_tick=on_tick)
    if proc.cancelled:
        raise ScanCancelled()
    errors: list[str] = []
    status = "ran"
    if proc.timed_out:
        errors.append(f"bandit: timed out after {settings.scanner_timeout_s} s")
        status = "partial"
    if proc.killed_for_memory:
        errors.append("bandit: stopped because it exceeded the memory limit")
        status = "partial"
    issues = []
    parse_errors: list[str] = []
    error_files: set[str] = set()
    if out.is_file():
        size = out.stat().st_size
        if size > MAX_BANDIT_JSON_BYTES:
            errors.append(
                f"bandit: output is {size / 1024**2:.0f} MiB, over the "
                f"{MAX_BANDIT_JSON_BYTES // 1024**2} MiB limit; its results were not read"
            )
            status = "partial"
        else:
            try:
                issues, parse_errors, error_files = parse_bandit_output(out.read_bytes())
            except ValueError as exc:
                errors.append(f"bandit: {exc}")
                status = "partial"
    else:
        # no JSON at all (crash, timeout or kill): nothing was scanned
        if status == "ran":
            tail = proc.stderr.decode("utf-8", errors="replace")[-500:].strip()
            errors.append(f"bandit: produced no output (exit {proc.returncode}). {tail}".strip())
        status = "skipped"
    errors.extend(parse_errors)
    errors = [relativise_error(e, ws.src) for e in errors]
    skip_code = "no_output" if status == "skipped" else None
    diag = _bandit_diag(
        returncode=proc.returncode,
        duration_s=round(proc.duration_s, 2),
        timed_out=proc.timed_out,
        killed_for_memory=proc.killed_for_memory,
        errors=errors,
        status=status,
        skip_code=skip_code,
        files_scanned=python_count,
    )
    drafts = normalize_bandit(issues, ws.src, check=lambda: _check_cancel(cancel))
    if selected is not None:
        drafts = [d for d in drafts if d.category in selected or d.category == Category.meta]
    outcome = ScannerOutcome(status, skip_code, applicable, caps.bandit_available)  # type: ignore[arg-type]
    unchecked = {relative_file(f, ws.src) for f in error_files} & scanned
    result = BanditPhase(drafts, diag, outcome, scanned, unchecked)
    _store_bandit(sf, scan_id, events, result, cancel)
    msg = f"Bandit reported {len(issues)} issue(s)"
    if parse_errors:
        msg += f"; {len(parse_errors)} file(s) could not be parsed"
    events.log(
        "bandit", msg, level="warn" if errors else "info", pct=band.hi if band else SCANNER_SPAN[1]
    )
    return result


def _store_bandit(
    sf, scan_id: str, events: ScanEvents, phase: BanditPhase, cancel: CancelToken
) -> None:
    """Diagnostics first (they survive a later failure), then rows, then their events."""
    events.diagnostic("bandit", phase.diag)
    stored = persist_drafts(sf, scan_id, phase.drafts, check=lambda: _check_cancel(cancel))
    events.findings(stored.inserted)


def _join_names(names: list[str]) -> str:
    if len(names) <= 1:
        return "".join(names)
    return f"{', '.join(names[:-1])} and {names[-1]}"


def semgrep_unavailable_message(reason: str | None, languages: set[str]) -> str:
    """The plain-language warning when Semgrep cannot run; names only languages in the upload."""
    why = f" ({reason})" if reason else ""
    named = [label for key, label in SEMGREP_LANGUAGE_NAMES if key in languages]
    if not named:
        return f"Semgrep isn't available on this PC{why}; Python is still checked by Bandit."
    return (
        f"Semgrep isn't available on this PC{why}. {_join_names(named)} files were not scanned; "
        "Python is still checked by Bandit."
    )


@dataclass
class SemgrepPhase:
    drafts: list[FindingDraft]
    diag: dict  # spec 5.7 shape, every key present
    outcome: ScannerOutcome
    scanned: set[str]  # paths.scanned relativised and intersected with the inventory
    errors: list[str]  # user-facing: level=error entries, timeout, memory kill, no output
    merged: int = 0  # drafts that merged into rows already stored (Bandit's)
    # Files in `scanned` Semgrep only partly parsed or gave up on (timeout, memory): not
    # re-checked for carry-forward (R44), though they still count as scanned for the summary.
    unchecked: set[str] = field(default_factory=set)


@dataclass(frozen=True)
class _SemgrepSkip:
    code: str  # one of COVERAGE_REASON_CODES
    message: str
    level: str
    errors: list[str]  # diagnostics only


def _empty_ruleset() -> RuleSet:
    counts = {"default": 0, "nodejsscan": 0, "custom": 0}
    return RuleSet((), frozenset(), {}, counts, False)


def _load_ruleset(settings: Settings) -> RuleSet:
    """The Semgrep rule set; one that cannot be read counts as missing, never fails the scan."""
    try:
        ruleset = load_ruleset(settings.rules_dir)
    except Exception:
        log.exception("could not read the Semgrep rules in %s", settings.rules_dir)
        return _empty_ruleset()
    if ruleset.vendor_ok:
        return ruleset
    # missing or edited packs are never handed to Semgrep: only our own custom rules run
    configs = tuple(c for c in ruleset.configs if c.parent.name != "vendor")
    counts = {**ruleset.counts, "default": 0, "nodejsscan": 0}
    return replace(ruleset, configs=configs, counts=counts)


OVERRIDES_UNREADABLE_WARNING = (
    "semgrep_overrides.yaml could not be read; rules were mapped to categories without it"
)


def _load_overrides_safely(settings: Settings) -> Overrides | None:
    """The category overrides, or None when the file is malformed (never fails the scan)."""
    try:
        return load_overrides(settings.rules_dir / OVERRIDES_FILE)
    except Exception:
        log.exception("could not read %s", settings.rules_dir / OVERRIDES_FILE)
        return None


def _semgrep_available(caps: Capabilities, ruleset: RuleSet) -> bool:
    return caps.semgrep_available and (ruleset.vendor_ok or ruleset.has_custom)


def _semgrep_targeted_detector(selected: list[str] | None) -> bool:
    if selected is None:
        return True
    for name in selected:
        try:
            if covers("semgrep", Category(name)):
                return True
        except ValueError:
            continue
    return False


def _semgrep_skip(
    caps: Capabilities,
    ruleset: RuleSet,
    selected: list[str] | None,
    files: list,
) -> _SemgrepSkip | None:
    """Why Semgrep will not start for this scan (spec 5.6.1 order), or None when it will."""
    readable = [fi for fi in files if not fi.skipped_reason]
    if not caps.semgrep_available:
        reason = caps.semgrep_reason
        languages = {fi.language for fi in readable if fi.language}
        return _SemgrepSkip(
            "semgrep_unavailable",
            semgrep_unavailable_message(reason, languages),
            "warn",
            [
                f"semgrep: unavailable on this machine ({reason})"
                if reason
                else "semgrep: unavailable on this machine"
            ],
        )
    if not ruleset.vendor_ok and not ruleset.has_custom:
        return _SemgrepSkip("rules_missing", RULES_MISSING_MESSAGE, "warn", [RULES_MISSING_ERROR])
    if not _semgrep_targeted_detector(selected):
        return _SemgrepSkip(
            "no_detector",
            "Semgrep skipped: the selected categories have no Semgrep rules",
            "info",
            [],
        )
    if not readable:
        return _SemgrepSkip(
            "no_supported_files",
            "No readable files in the upload; Semgrep has nothing to scan",
            "info",
            [],
        )
    return None


def _semgrep_diag(
    *,
    status: str,
    skip_code: str | None,
    errors: list[str],
    rules: dict,
    returncode: int | None = None,
    duration_s: float = 0.0,
    timed_out: bool = False,
    killed_for_memory: bool = False,
    version: str | None = None,
    jobs: int = 0,
    max_memory_mib: int = 0,
    retried_single_job: bool = False,
    files_scanned: int = 0,
    results_raw: int = 0,
    results_kept: int = 0,
    dropped: dict | None = None,
    warnings: list[str] | None = None,
    warning_counts: dict | None = None,
    files_timed_out: int = 0,
) -> dict:
    return {
        "returncode": returncode,
        "duration_s": duration_s,
        "timed_out": timed_out,
        "killed_for_memory": killed_for_memory,
        "errors": errors,
        "status": status,
        "skip_code": skip_code,
        "version": version,
        "jobs": jobs,
        "max_memory_mib": max_memory_mib,
        "retried_single_job": retried_single_job,
        "rules": dict(rules),
        "files_scanned": files_scanned,
        "results_raw": results_raw,
        "results_kept": results_kept,
        "dropped": dropped or {"non_security": 0, "positive_marker": 0, "targeted": 0, "capped": 0},
        "warnings": warnings or [],
        "warning_counts": warning_counts or {},
        "files_timed_out": files_timed_out,
    }


def _phase_semgrep(
    sf,
    events: ScanEvents,
    scan_id: str,
    ws: Workspace,
    settings: Settings,
    cancel: CancelToken,
    caps: Capabilities,
    files: list,
    selected: list[str] | None,
    band: ProgressBand | None,
    est_s: float,
    budget: int,
    *,
    ruleset: RuleSet | None = None,
) -> SemgrepPhase:
    """Run (or skip) Semgrep, store its diagnostics and findings, announce them."""
    ruleset = ruleset if ruleset is not None else _load_ruleset(settings)
    readable = {fi.rel_path for fi in files if not fi.skipped_reason}
    applicable = bool(readable)
    available = _semgrep_available(caps, ruleset)
    skip = _semgrep_skip(caps, ruleset, selected, files)
    if skip is not None:
        diag = _semgrep_diag(
            status="skipped", skip_code=skip.code, errors=skip.errors, rules=ruleset.counts
        )
        outcome = ScannerOutcome("skipped", skip.code, applicable, available)
        events.log("semgrep", skip.message, level=skip.level, pct=SCANNER_SPAN[1])
        events.diagnostic("semgrep", diag)
        return SemgrepPhase([], diag, outcome, set(), [])
    write_semgrepignore(ws, [fi.rel_path for fi in files if fi.skipped_reason])
    jobs = semgrep_jobs(settings)
    events.log(
        "semgrep",
        f"Running Semgrep ({ruleset.rule_count:,} rules, {jobs} jobs)",
        pct=band.lo if band else SCANNER_SPAN[0],
    )
    on_tick = (lambda t: band.at(tick_fraction(t, est_s))) if band else None
    run = run_semgrep(
        ws,
        settings,
        cancel,
        ruleset,
        on_tick=on_tick,
        on_retry=lambda: events.log(
            "semgrep", "Semgrep stopped with parallel jobs; retrying with one job", level="warn"
        ),
    )
    proc = run.result
    if proc.cancelled:
        raise ScanCancelled()
    loaded = load_output(run.output)
    parsed = loaded.output
    errors: list[str] = []
    status = "ran"
    skip_code: str | None = None
    if proc.timed_out:
        errors.append(f"semgrep: timed out after {settings.scanner_timeout_s} s")
        status = "partial"
    if proc.killed_for_memory:
        errors.append("semgrep: stopped because it exceeded the memory limit")
        status = "partial"
    if loaded.problem == "oversize":
        errors.append(
            f"semgrep: output is {loaded.size / 1024**2:.0f} MiB, over the "
            f"{MAX_SEMGREP_JSON_BYTES // 1024**2} MiB limit; its results were not read"
        )
        status = "partial"
    elif parsed is None:  # no JSON at all (crash, kill, timeout) or JSON that cannot be trusted
        if loaded.problem == "invalid":
            errors.append("semgrep: output is not valid JSON")
        elif status == "ran":
            tail = proc.stderr.decode("utf-8", errors="replace")[-500:].strip()
            errors.append(f"semgrep: produced no output (exit {proc.returncode}). {tail}".strip())
        status, skip_code = "skipped", "no_output"
    warnings: list[str] = []
    warning_counts: dict[str, int] = {}
    scanned: set[str] = set()
    unchecked: set[str] = set()
    files_timed_out = 0
    parse_failed = 0
    drafts: list[FindingDraft] = []
    results_raw = results_kept = 0
    dropped = None
    if parsed is not None:
        error_messages: list[str] = []
        limit_files: set[str] = set()
        parse_files: set[str] = set()
        for n, entry in enumerate(parsed.errors):
            rel = relative_file(entry.path, ws.src) if entry.path else ""
            if entry.level == "error":
                text = f"semgrep: {entry.message}".strip()
                if text not in error_messages:
                    error_messages.append(text)
                continue
            kind = entry.types[0] if entry.types else "Unknown"
            warning_counts[kind] = warning_counts.get(kind, 0) + 1
            if len(warnings) < WARNINGS_MAX:
                where = f"{rel}: " if rel else ""
                warnings.append(relativise_error(f"{kind}: {where}{entry.message}", ws.src))
            if kind == "PartialParsing":
                parse_files.add(rel or f"#{n}")
            if any(t in _FILE_LIMIT_TYPES for t in entry.types):
                limit_files.add(rel or f"#{n}")
        if error_messages:
            errors.extend(relativise_error(m, ws.src) for m in error_messages[:SEMGREP_ERRORS_MAX])
            status = "partial"
        scanned = {relative_file(p, ws.src) for p in parsed.scanned} & readable
        unchecked = (parse_files | limit_files) & scanned
        files_timed_out = len(limit_files)
        if files_timed_out > max(FILES_TIMED_OUT_MIN, FILES_TIMED_OUT_SHARE * len(scanned)):
            status = "partial"
        parse_failed = len(parse_files)
        if proc.timed_out:
            events.log(
                "semgrep",
                f"Semgrep timed out after {settings.scanner_timeout_s} s; results so far were kept",
                level="warn",
            )
        if parse_failed:
            events.log("semgrep", f"Semgrep could not parse {parse_failed} file(s)", level="warn")
        overrides = _load_overrides_safely(settings)
        if overrides is None:
            warnings.insert(0, OVERRIDES_UNREADABLE_WARNING)
            del warnings[WARNINGS_MAX:]
        norm = normalize_semgrep(
            parsed,
            ws.src,
            ruleset,
            overrides=overrides if overrides is not None else EMPTY_OVERRIDES,
            selected=selected,
            budget=max(0, budget),
            check=lambda: _check_cancel(cancel),
        )
        if norm.unresolved and len(warnings) < WARNINGS_MAX:
            warnings.append(
                f"{len(norm.unresolved)} rule id(s) could not be matched to a known rule"
            )
        drafts, results_raw, results_kept, dropped = (
            norm.drafts,
            norm.results_raw,
            norm.results_kept,
            norm.dropped,
        )
    errors = [relativise_error(e, ws.src) for e in errors]
    diag = _semgrep_diag(
        status=status,
        skip_code=skip_code,
        errors=errors,
        rules=ruleset.counts,
        returncode=proc.returncode,
        duration_s=round(proc.duration_s, 2),
        timed_out=proc.timed_out,
        killed_for_memory=proc.killed_for_memory,
        version=parsed.version if parsed and parsed.version else caps.semgrep_version,
        jobs=run.jobs,
        max_memory_mib=run.max_memory_mib,
        retried_single_job=run.retried_single_job,
        files_scanned=len(scanned),
        results_raw=results_raw,
        results_kept=results_kept,
        dropped=dropped,
        warnings=warnings,
        warning_counts=warning_counts,
        files_timed_out=files_timed_out,
    )
    outcome = ScannerOutcome(status, skip_code, applicable, available)  # type: ignore[arg-type]
    events.diagnostic("semgrep", diag)
    stored = persist_drafts(sf, scan_id, drafts, check=lambda: _check_cancel(cancel))
    events.findings(stored.inserted)
    events.log(
        "semgrep",
        f"Semgrep reported {results_raw} issue(s); {len(stored.inserted)} kept after merging",
        level="warn" if errors else "info",
        pct=band.hi if band else SCANNER_SPAN[1],
    )
    return SemgrepPhase(drafts, diag, outcome, scanned, errors, stored.merged, unchecked)


def _phase_analyzers(
    sf,
    events: ScanEvents,
    scan_id: str,
    ws: Workspace,
    settings: Settings,
    cancel: CancelToken,
    files: list,
    selected: list[str] | None,
    band: ProgressBand | None,
    *,
    est_s: float,
    budget: int,
) -> AnalyzerPhase:
    """Run the route analyzer (M3 spec §7.1). A cancel or a vanished scan propagates; any other
    failure skips the route checks and never fails the scan."""
    try:
        return run_analyzer_phase(
            sf,
            events,
            scan_id,
            ws,
            settings,
            cancel,
            files,
            selected,
            band,
            est_s=est_s,
            budget=budget,
        )
    except (ScanCancelled, ScanVanished):
        raise
    except Exception as exc:
        log.exception("scan %s: the analyzers phase failed", scan_id)
        events.log(
            "analyzers",
            "Route analysis failed; route checks were skipped",
            level="warn",
        )
        events.progress(ANALYZERS_BAND[1])
        # the type name only, through the builtin allow-list: the message (and a non-builtin
        # name) can quote upload text (re-review minor B)
        name = exception_name(type(exc).__name__)
        return skipped_phase(f"analyzer: {name}"[:ANALYZER_ERROR_MAX])


def _finish(sf, scan_id: str, status: str, error_text: str | None = None) -> None:
    with sf() as s:
        scan = s.get(Scan, scan_id)
        if scan is None:
            return  # deleted meanwhile: there is nothing left to finish
        if status in ("cancelled", "failed"):  # R42: a scan that did not finish has no findings
            s.execute(delete(Finding).where(Finding.scan_id == scan_id))
            scan.routes_json = "[]"  # nor a routes document (M3 §7.6)
        scan.status = status
        scan.error_text = error_text
        scan.finished_at = utcnow()
        s.commit()


def run_scan(scan_id: str, session_factory, settings: Settings, cancel: CancelToken) -> None:
    sf = session_factory
    with sf() as s:
        scan = s.get(Scan, scan_id)
        if scan is None or scan.status in _FINISHED:
            log.warning("run_scan: scan %s missing or already finished", scan_id)
            return
        if scan.kind != CODE_KIND:  # its own job kind runs it (R62, R65): leave the row alone
            log.warning("run_scan: scan %s is a %s scan; skipped", scan_id, scan.kind)
            return
        upload = s.get(Upload, scan.upload_id) if scan.upload_id else None
        caps = load_capabilities(settings.capabilities_path)
        scan.status = "running"
        scan.started_at = utcnow()
        scan.capabilities_json = json.dumps(caps.to_dict())
        selected = None if scan.mode == "full" else list(json.loads(scan.categories_json))
        upload_kind = upload.kind if upload else "zip"
        stored_path = upload.stored_path if upload else None
        display_name = upload.display_name if upload else None
        s.commit()
    events = ScanEvents(sf, scan_id)
    current_phase = "extract"
    ws: Workspace | None = None
    try:
        _check_cancel(cancel)
        ws, quarantined, nested = _phase_extract(
            sf, scan_id, events, settings, upload_kind, stored_path, display_name
        )
        meta = meta_drafts(quarantined, nested)
        if meta:
            stored = persist_drafts(sf, scan_id, meta, check=lambda: _check_cancel(cancel))
            events.findings(stored.inserted)
        _check_cancel(cancel)
        current_phase = "inventory"
        files = _phase_inventory(sf, scan_id, events, ws)
        extra = hooks.run_post_inventory(
            hooks.PostInventoryContext(
                scan_id, ws.src, files, lambda: _check_cancel(cancel), events
            )
        )
        # Bandit only reads *.py: count by suffix whatever the inventory says about the file
        py_files = [fi for fi in files if fi.rel_path.lower().endswith(".py")]
        py_readable = [fi for fi in py_files if not fi.skipped_reason]
        python_skipped = len(py_files) - len(py_readable)
        py_bytes = sum(fi.size_bytes for fi in py_readable)
        starts = _bandit_skip(caps, selected, len(py_readable), python_skipped) is None
        ruleset = _load_ruleset(settings)
        readable_bytes = sum(fi.size_bytes for fi in files if not fi.skipped_reason)
        analyzer_bytes = sum(
            fi.size_bytes
            for fi in files
            if not fi.skipped_reason and analyzer_limits.is_candidate(fi.rel_path)
        )
        semgrep_starts = _semgrep_skip(caps, ruleset, selected, files) is None
        bands = plan_scanner_bands(
            py_bytes,
            readable_bytes,
            bandit_runs=starts,
            semgrep_runs=semgrep_starts,
            analyzer_bytes=analyzer_bytes,
        )
        band = events.band(*bands.bandit) if bands.bandit else None
        _check_cancel(cancel)
        current_phase = "bandit"
        bandit = _phase_bandit(
            sf,
            scan_id,
            events,
            ws,
            settings,
            cancel,
            caps,
            selected,
            [fi.rel_path for fi in py_readable],
            python_skipped,
            band,
            bands.est_bandit_s,
            # a skipped Bandit must not push the bar over Semgrep's band
            skip_pct=SCANNER_SPAN[0] if semgrep_starts else SCANNER_SPAN[1],
        )
        _check_cancel(cancel)
        current_phase = "semgrep"
        semgrep = _phase_semgrep(
            sf,
            events,
            scan_id,
            ws,
            settings,
            cancel,
            caps,
            files,
            selected,
            events.band(*bands.semgrep) if bands.semgrep else None,
            bands.est_semgrep_s,
            MAX_FINDINGS_PER_SCAN - len(bandit.drafts),
            ruleset=ruleset,
        )
        _check_cancel(cancel)
        current_phase = "analyzers"
        analyzer = _phase_analyzers(
            sf,
            events,
            scan_id,
            ws,
            settings,
            cancel,
            files,
            selected,
            events.band(*ANALYZERS_BAND),
            est_s=bands.est_analyzer_s,
            budget=MAX_FINDINGS_PER_SCAN - len(bandit.drafts) - len(semgrep.drafts),
        )
        _check_cancel(cancel)
        current_phase = "summary"
        events.log("summary", "Scoring findings", pct=SUMMARY_STEPS[0])
        merged = semgrep.merged + analyzer.merged
        if merged > 0:
            events.log("summary", f"Merged {merged} duplicate finding(s) across scanners")
        with sf() as s:  # merged findings are fewer than the drafts: score what was stored
            rows = list(s.scalars(select(Finding).where(Finding.scan_id == scan_id)))
        coverage, reasons = compute_coverage(
            selected,
            {"bandit": bandit.outcome, "semgrep": semgrep.outcome},
            analyzer=analyzer.outcomes,
        )
        summary = compute_summary(
            rows,
            coverage,
            {
                "scanner_errors": [*bandit.diag["errors"], *semgrep.errors, *analyzer.errors],
                "scanner": {
                    "bandit": bandit.diag,
                    "semgrep": semgrep.diag,
                    "analyzer": analyzer.diag,
                },
            },
        )
        summary["coverage_reasons"] = reasons
        if analyzer.summary:  # absent when no routes document was written
            summary["routes"] = analyzer.summary
        summary.update(extra)  # post-inventory keys (R74); never a reserved key
        semgrep_reason = (
            semgrep.outcome.skip_code
            if semgrep.outcome.skip_code in _SEMGREP_REASONS_FOR_LANGUAGES
            else None
        )
        summary["languages"] = compute_languages(
            files, bandit.scanned, semgrep.scanned, semgrep_reason
        )
        summary["files_scanned"] = len(bandit.scanned | semgrep.scanned)
        events.progress(SUMMARY_STEPS[1], force=True)
        with sf() as s:
            row = s.get(Scan, scan_id)
            if row is None:
                raise ScanVanished()
            row.summary_json = json.dumps(summary)
            # Files a tool failed to parse or gave up on were not re-checked: their old findings
            # stay open (R44); they still count in languages / files_scanned above.
            ran = {
                name: phase.scanned - phase.unchecked
                for name, phase in (("bandit", bandit), ("semgrep", semgrep))
                if phase.outcome.status == "ran"
            }
            # same session, no own commit
            carry = carry_forward(
                s,
                scan_id,
                utcnow(),
                coverage,
                scanners=ran,
                reasons=reasons,
                analyzer=AnalyzerRecheck(
                    analyzer.outcomes,
                    frozenset(analyzer.detectors_ran),
                    frozenset(analyzer.rechecked),
                ),
            )
            summary["carry"] = {
                "previous_scan_id": carry.previous_scan_id,
                "carried": carry.carried,
                "resolved": carry.resolved,
            }
            summary["by_status"] = count_by_status(s, [scan_id])[scan_id]
            row.summary_json = json.dumps(summary)
            s.commit()
        events.progress(SUMMARY_STEPS[2], force=True)
        if carry.carried > 0:
            events.log(
                "summary", f"Carried triage for {carry.carried} finding(s) from the previous scan"
            )
        log.debug(
            "scan %s carry-forward matched exact=%d base=%d content=%d",
            scan_id,
            carry.matched_exact,
            carry.matched_base,
            carry.matched_content,
        )
        events.done(_done_message(summary))
    except ScanCancelled:
        if cancel.reason == SHUTDOWN:  # the server is stopping: the user did not cancel
            _fail(sf, scan_id, current_phase, INTERRUPTED_TEXT, "")
        else:
            _finish(sf, scan_id, "cancelled")
            emit(sf, scan_id, current_phase, "Cancelled by user", level="warn")
    except ScanVanished:
        log.info("scan %s was deleted while running; stopping", scan_id)
    except UploadRejected as exc:
        _fail(sf, scan_id, current_phase, exc.message, exc.hint)
    except BombDetected as exc:
        _fail(
            sf,
            scan_id,
            current_phase,
            f"The archive looks like a decompression bomb ({exc}).",
            RUN_AGAIN_HINT,
        )
    except ScanFailed as exc:
        _fail(sf, scan_id, current_phase, exc.message, exc.hint)
    except Exception as exc:  # the worker must never die on one bad upload
        log.exception("scan %s failed in phase %s", scan_id, current_phase)
        _fail(sf, scan_id, current_phase, f"{type(exc).__name__}: {exc}", RUN_AGAIN_HINT)
    else:
        # no _check_cancel from here on: the scan is done whatever happens to the hooks (R11)
        _run_hooks(sf, scan_id, settings, cancel, caps)
    finally:
        _drop_orphaned_workspace(sf, scan_id, ws)


def _drop_orphaned_workspace(sf, scan_id: str, ws: Workspace | None) -> None:
    """A row deleted mid-run (a single, bulk or project delete, R48) leaves its workspace to us:
    the delete may not have known the path yet, or could not remove files a scanner held open."""
    if ws is None:
        return
    try:
        with sf() as s:
            if s.get(Scan, scan_id) is not None:
                return
        remove_tree(ws.root)
    except Exception:
        log.exception("scan %s: could not remove workspace %s", scan_id, ws.root)


def _fail(sf, scan_id: str, phase: str, message: str, hint: str) -> None:
    _finish(sf, scan_id, "failed", message)
    emit(sf, scan_id, phase, f"{message} {hint}".strip(), level="error")
