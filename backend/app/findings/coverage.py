"""Coverage over Bandit, Semgrep and the route analyzer, and the per-language footer data."""

from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from typing import Literal

from app.findings.categories import (
    ANALYZER_CATEGORIES,
    BANDIT_CATEGORIES,
    NO_SEMGREP_RULES,
    REAL_CATEGORIES,
    Category,
)

COVERAGE_REASON_CODES = (
    "no_detector",
    "scanner_unavailable",
    "no_python_files",
    "all_files_skipped",
    "no_output",
    "not_applicable",
    "targeted_excluded",
    "semgrep_unavailable",
    "rules_missing",
    "no_supported_files",
    "no_framework_detected",  # M3 (route intelligence)
    "framework_unsupported",  # M3
)
# The only codes that may label a `partial` category; `framework_unsupported` wins (R75).
PARTIAL_REASON_CODES = ("framework_unsupported", "no_framework_detected")
# Network (M5) and email (M6) scans keep their own vocabularies, never mixed into the code list.
NETWORK_REASON_CODES = (
    "probe_off",
    "no_http_service",
    "no_login_page",
    "target_unreachable",
    "cap_reached",
    "time_limit",
    "tls_probe_limited",
    "server_errors",
    "not_applicable",
)
EMAIL_REASON_CODES = ("records_not_provided", "dns_incomplete")

FOOTER_LANGUAGES = (
    "python",
    "javascript",
    "typescript",
    "php",
    "ruby",
    "go",
    "java",
    "kotlin",
    "dart",
    "shell",
    "html",
    "yaml",
    "json",
    "dockerfile",
    "sql",
)
SEMGREP_LANGUAGES = frozenset(FOOTER_LANGUAGES) - {"dart"}

_UNAVAILABLE_CODE = {"bandit": "scanner_unavailable", "semgrep": "semgrep_unavailable"}


@dataclass(frozen=True)
class ScannerOutcome:
    status: Literal["ran", "partial", "skipped"]
    skip_code: str | None
    applicable: bool  # the scan had at least one readable file this scanner reads
    available: bool  # installed (and, for Semgrep, rules present)


def covers(tool: str, category: Category) -> bool:
    if tool == "bandit":
        return category in BANDIT_CATEGORIES
    if tool == "semgrep":
        return category not in NO_SEMGREP_RULES
    if tool == "analyzer":
        return category in ANALYZER_CATEGORIES
    return False


def compute_coverage(
    selected: list[str] | None,
    outcomes: dict[str, ScannerOutcome],
    *,
    analyzer: Mapping[str, ScannerOutcome] | None = None,
) -> tuple[dict[str, str], dict[str, str]]:
    """Spec §6.7 steps 1-5 over the tools present in `outcomes` (bandit, then semgrep), plus
    the analyzer's per-category outcome for every category keyed in `analyzer` (M3 §7.5).

    Step 6: a `partial` category takes the analyzer's reason when it is a PARTIAL_REASON_CODES
    code. `analyzer=None` gives the pre-M3 result exactly.
    """
    tools = [t for t in ("bandit", "semgrep") if t in outcomes]
    coverage: dict[str, str] = {}
    reasons: dict[str, str] = {}
    for cat in REAL_CATEGORIES:
        key = str(cat)
        if selected is not None and key not in selected:
            coverage[key], reasons[key] = "n/a", "targeted_excluded"
            continue
        if cat == Category.email_auth:
            coverage[key], reasons[key] = "n/a", "not_applicable"
            continue
        by_tool: dict[str, ScannerOutcome] = {t: outcomes[t] for t in tools if covers(t, cat)}
        if analyzer is not None and key in analyzer:
            by_tool["analyzer"] = analyzer[key]
        covering = list(by_tool)
        if not covering:
            coverage[key], reasons[key] = "skipped", "no_detector"
            continue
        usable = [t for t in covering if by_tool[t].available and by_tool[t].applicable]
        if not usable:
            coverage[key] = "skipped"
            reasons[key] = _unusable_code(covering, by_tool)
            continue
        states = [by_tool[t].status for t in usable]
        if all(s == "ran" for s in states):
            coverage[key] = "ran"
        elif any(s in ("ran", "partial") for s in states):
            coverage[key] = "partial"
            mine = by_tool.get("analyzer")
            if (
                mine is not None
                and mine.status == "partial"
                and mine.skip_code in PARTIAL_REASON_CODES
            ):
                reasons[key] = mine.skip_code
        else:
            coverage[key] = "skipped"
            reasons[key] = by_tool[usable[0]].skip_code or "no_output"
    return coverage, reasons


def _unusable_code(covering: list[str], outcomes: Mapping[str, ScannerOutcome]) -> str:
    for tool in covering:  # a covering detector was applicable but unavailable
        outcome = outcomes[tool]
        if outcome.applicable and not outcome.available:
            return outcome.skip_code or _UNAVAILABLE_CODE.get(tool, "scanner_unavailable")
    available = [t for t in covering if outcomes[t].available]
    if available == ["bandit"]:
        return outcomes["bandit"].skip_code or "no_supported_files"
    return "no_supported_files"


def compute_languages(
    files: Sequence,
    bandit_scanned: set[str],
    semgrep_scanned: set[str],
    semgrep_reason: str | None,
) -> dict[str, dict]:
    """Per-language coverage for the results footer (spec §6.7)."""
    readable: dict[str, int] = {}
    skipped: dict[str, int] = {}
    scanned: dict[str, int] = {}
    scanners: dict[str, set[str]] = {}
    other = 0
    for f in files:
        lang = f.language
        if f.skipped_reason is not None:
            if lang in FOOTER_LANGUAGES:
                skipped[lang] = skipped.get(lang, 0) + 1
            continue
        in_bandit = f.rel_path in bandit_scanned
        in_semgrep = f.rel_path in semgrep_scanned
        if lang is None:
            other += in_semgrep
            continue
        if lang not in FOOTER_LANGUAGES:
            continue
        readable[lang] = readable.get(lang, 0) + 1
        if in_bandit or in_semgrep:
            scanned[lang] = scanned.get(lang, 0) + 1
        if in_bandit:
            scanners.setdefault(lang, set()).add("bandit")
        if in_semgrep:
            scanners.setdefault(lang, set()).add("semgrep")
    languages: dict[str, dict] = {}
    for lang in FOOTER_LANGUAGES:
        n_files = readable.get(lang, 0)
        if n_files == 0:
            continue  # nothing readable (all skipped, or absent)
        n_scanned = scanned.get(lang, 0)
        status = "ran" if n_scanned == n_files else "partial" if n_scanned else "not_scanned"
        reason = None
        if status != "ran":
            reason = semgrep_reason if lang in SEMGREP_LANGUAGES else "no_detector"
        languages[lang] = {
            "files": n_files,
            "skipped": skipped.get(lang, 0),
            "scanned": n_scanned,
            "scanners": [t for t in ("bandit", "semgrep") if t in scanners.get(lang, set())],
            "status": status,
            "reason": reason,
        }
    if other:
        languages["other"] = {
            "files": other,
            "skipped": 0,
            "scanned": other,
            "scanners": ["semgrep"],
            "status": "ran",
            "reason": None,
        }
    return languages
