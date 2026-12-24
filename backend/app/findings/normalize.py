"""Bandit issues -> FindingDraft: categories, severities, snippets, context and confidence.

Reads the (read-only, symlink-free) workspace `src` tree for surrounding context lines only; it
never executes anything and never reads more than the lines it needs.
"""

import posixpath
import re
from collections.abc import Callable, Sequence
from dataclasses import dataclass
from pathlib import Path, PurePosixPath, PureWindowsPath

from app.findings.categories import (
    CATEGORY_META,
    Category,
    b311_context_matches,
    category_for_bandit,
)
from app.findings.schema import FindingDraft
from app.findings.semgrep_map import Overrides, category_for_semgrep, drop_reason, parse_cwes
from app.scanners.parsers import BanditIssue, SemgrepOutput, SemgrepResult
from app.scanners.semgrep_rules import RuleSet, strip_config_prefix

BANDIT_SEVERITY = {"HIGH": "high", "MEDIUM": "medium", "LOW": "low", "UNDEFINED": "info"}
BANDIT_CONFIDENCE = {"HIGH": "high", "MEDIUM": "medium", "LOW": "low", "UNDEFINED": "low"}
LOW_CONFIDENCE_PATH = re.compile(
    r"(^|/)(tests?|__tests__|fixtures)/|(^|/)test_[^/]*\.py$|(^|/)conftest\.py$"
    r"|\.spec\.|_test\.py$|\.example$|settings/dev\.py$"
)
_LINE_PREFIX = re.compile(r"^(\d+) ?(.*)$")
_ACRONYMS = frozenset(
    {
        "sql", "ssl", "tls", "xml", "jwt", "http", "https", "url", "yaml", "xss", "csrf",
        "ssrf", "ftp", "md5", "sha1", "api", "json", "html", "ip", "os", "xxe", "sqli",
        "ldap", "nosql", "ssti", "redos", "cors", "cwe", "xpath",
    }
)  # fmt: skip
_CONFIDENCE_DOWN = {"high": "medium", "medium": "low", "low": "low"}
_SNIPPET_MAX_LINES = 20
_MAX_LINE_CHARS = 400
_DRAIN_CHUNK = 64 * 1024
MAX_CONTEXT_LINES = 200
MAX_FINDINGS_PER_RULE_FILE = 200
MAX_FINDINGS_PER_SCAN = 5000
CHECK_EVERY = 200  # items between calls to the caller's cancel check
_LIMIT_DETAIL_ROWS = 20
_SEVERITY_RANK = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}


def _truncate(line: str, max_chars: int) -> str:
    line = line.rstrip("\r\n")
    return line if len(line) <= max_chars else line[: max(max_chars - 1, 0)] + "…"


def _safe_rel_path(rel_path: str) -> str | None:
    """Return a normalised relative posix path, or None if it is empty, absolute or escaping."""
    if not rel_path or "\x00" in rel_path:
        return None
    raw = rel_path.replace("\\", "/")
    if raw.startswith("/") or PureWindowsPath(rel_path).drive or PurePosixPath(raw).is_absolute():
        return None
    norm = posixpath.normpath(raw)
    if norm in (".", "") or norm == ".." or norm.startswith("../"):
        return None
    return norm


def _read_line(f, cap_bytes: int) -> bytes:
    """Read one line, keeping at most `cap_bytes` of it and discarding the rest of that line."""
    raw = f.readline(cap_bytes)
    if len(raw) >= cap_bytes and not raw.endswith(b"\n"):
        while True:
            rest = f.readline(_DRAIN_CHUNK)
            if not rest or rest.endswith(b"\n"):
                break
    return raw


def _window(line_start: int, line_end: int, radius: int) -> tuple[int, int] | None:
    """1-based inclusive (first, last) of the context window, or None for an unusable range."""
    if line_end < 1 or line_end < line_start:
        return None
    first = max(1, line_start - max(radius, 0))
    # Cap the window (a Bandit line_range can span a whole huge function): keep the lines from
    # `first` onwards.
    last = min(line_end + max(radius, 0), first + MAX_CONTEXT_LINES - 1)
    return first, last


def _merge(windows: list[tuple[int, int]]) -> list[tuple[int, int]]:
    merged: list[tuple[int, int]] = []
    for first, last in sorted(windows):
        if merged and first <= merged[-1][1] + 1:
            merged[-1] = (merged[-1][0], max(merged[-1][1], last))
        else:
            merged.append((first, last))
    return merged


def read_contexts(
    src: Path,
    rel_path: str,
    ranges: list[tuple[int, int]],
    radius: int = 10,
    max_line_chars: int = 400,
) -> list[list[str]]:
    """Context windows [start - radius, end + radius] for every (line_start, line_end) in
    `ranges`, each line capped at `max_line_chars`. The file is streamed ONCE, stopping after the
    last needed line, and only lines inside a window are kept; any problem yields empty windows."""
    empty: list[list[str]] = [[] for _ in ranges]
    norm = _safe_rel_path(rel_path)
    windows = [_window(a, b, radius) for a, b in ranges]
    wanted = [w for w in windows if w is not None]
    if norm is None or not wanted:
        return empty
    merged = _merge(wanted)
    # A UTF-8 character is at most 4 bytes, so this keeps >= max_line_chars + 1 characters of an
    # over-long line, which is enough to know it needs the truncation marker.
    cap_bytes = 4 * max(max_line_chars, 1) + 4
    try:
        root = src.resolve()
        path = (root / norm).resolve()
        path.relative_to(root)
        if not path.is_file():
            return empty
        kept: dict[int, str] = {}
        idx = 0
        with open(path, "rb") as f:
            for number in range(1, merged[-1][1] + 1):
                raw = _read_line(f, cap_bytes)
                if not raw:
                    break
                while merged[idx][1] < number:
                    idx += 1
                if merged[idx][0] <= number:
                    kept[number] = _truncate(raw.decode("utf-8", errors="replace"), max_line_chars)
    except (OSError, ValueError, RuntimeError):
        return empty
    out: list[list[str]] = []
    for w in windows:
        if w is None:
            out.append([])
            continue
        lines: list[str] = []
        for number in range(w[0], w[1] + 1):
            if number not in kept:
                break  # past the end of the file
            lines.append(kept[number])
        out.append(lines)
    return out


def read_context(
    src: Path,
    rel_path: str,
    line_start: int,
    line_end: int,
    radius: int = 10,
    max_line_chars: int = 400,
) -> list[str]:
    """Lines [line_start - radius, line_end + radius] of `src/rel_path`, each capped at
    `max_line_chars`. Streams the file and stops after the window; any problem yields []."""
    return read_contexts(src, rel_path, [(line_start, line_end)], radius, max_line_chars)[0]


def strip_bandit_prefixes(code: str) -> list[str]:
    out: list[str] = []
    for raw in code.splitlines():
        m = _LINE_PREFIX.match(raw)
        out.append(m.group(2) if m else raw)
    return out


def _line_at(code: str, line_number: int) -> str | None:
    for raw in code.splitlines():
        m = _LINE_PREFIX.match(raw)
        if m and int(m.group(1)) == line_number:
            return m.group(2)
    return None


def humanise(test_name: str) -> str:
    words = [w for w in test_name.split("_") if w]
    if not words:
        return test_name
    out = [w.upper() if w.lower() in _ACRONYMS else w for w in words]
    if out[0].lower() not in _ACRONYMS:
        out[0] = out[0][:1].upper() + out[0][1:]
    return " ".join(out)


def _first_clause(text: str, limit: int = 120) -> str:
    clause = re.split(r"[.,;](?:\s|$)", text.strip(), maxsplit=1)[0].strip()
    return clause[:limit] if clause else text[:limit]


def lower_confidence(level: str) -> str:
    return _CONFIDENCE_DOWN.get(level, "low")


def _relativise(filename: str, src: Path) -> tuple[str, bool]:
    """(path relative to src with '/' separators, False) or (basename, True) when outside src."""
    if not filename:
        return "", False
    raw = filename.replace("\\", "/")
    absolute = raw.startswith("/") or bool(PureWindowsPath(filename).drive)
    if absolute:
        for candidate in (lambda: Path(filename).resolve(), lambda: Path(filename)):
            for base in (lambda: src.resolve(), lambda: src):
                try:
                    rel = posixpath.normpath(candidate().relative_to(base()).as_posix())
                except (ValueError, OSError, RuntimeError):
                    continue
                if rel in ("", ".") or rel == ".." or rel.startswith("../") or "/../" in rel:
                    continue
                if rel.startswith("/"):
                    continue
                return rel, False
        return PurePosixPath(raw).name or raw, True
    norm = posixpath.normpath(raw)
    if norm in (".", "") or norm == ".." or norm.startswith("../"):
        return PurePosixPath(raw).name or raw, True
    return norm, False


def relative_file(filename: str, src: Path) -> str:
    """Path of `filename` relative to `src` (posix separators); the basename if it is outside."""
    return _relativise(filename, src)[0]


def _limit_note(
    dropped: dict[tuple[str, str], int], kept: int, *, tool: str | None = None
) -> FindingDraft:
    """The meta note for dropped findings; `tool` gives a second scanner its own note."""
    total = sum(dropped.values())
    rows = sorted(dropped.items(), key=lambda kv: (-kv[1], kv[0]))[:_LIMIT_DETAIL_ROWS]
    what = f"{tool.capitalize()} findings" if tool else "findings"
    return FindingDraft(
        category=str(Category.meta),
        title=f"{total} more {what} not shown (limit reached)",
        severity="info",
        confidence="high",
        cwe=None,
        owasp=None,
        file=None,
        line_start=None,
        line_end=None,
        snippet="",
        context=[],
        evidence={
            "tool": "vibescan",
            "kind": "findings_limit",
            "dropped": total,
            "kept": kept,
            "max_per_rule_file": MAX_FINDINGS_PER_RULE_FILE,
            "max_per_scan": MAX_FINDINGS_PER_SCAN,
            "top_dropped": [{"rule_id": r, "file": f, "dropped": n} for (r, f), n in rows],
        },
        remediation=(
            "Only the first findings per rule and file (and per scan) are listed. Fix the ones "
            "shown and scan again to see the rest."
        ),
        source_tool="analyzer",
        rule_id="vibescan.meta.findings_limit" + (f".{tool}" if tool else ""),
    )


def cap_by_rule_file(
    keys: Sequence[tuple[str, str]],
    severities: Sequence[str],
    *,
    budget: int,
    check: Callable[[], None] | None = None,
) -> tuple[list[int], dict[tuple[str, str], int]]:
    """Indices to keep (original order) and dropped counts per (rule, file) key.

    At most MAX_FINDINGS_PER_RULE_FILE per key (first come, first kept), then at most `budget`
    overall, keeping the most severe (stable: ties keep the input order). The module constants
    are read at call time."""
    per_group: dict[tuple[str, str], int] = {}
    kept: list[int] = []
    dropped: dict[tuple[str, str], int] = {}
    for i, key in enumerate(keys):
        if check is not None and i % CHECK_EVERY == 0:
            check()
        per_group[key] = per_group.get(key, 0) + 1
        if per_group[key] > MAX_FINDINGS_PER_RULE_FILE:
            dropped[key] = dropped.get(key, 0) + 1
        else:
            kept.append(i)
    budget = max(budget, 0)
    if len(kept) > budget:
        ranked = sorted(kept, key=lambda i: _SEVERITY_RANK.get(severities[i], 4))
        for i in ranked[budget:]:
            dropped[keys[i]] = dropped.get(keys[i], 0) + 1
        kept = sorted(ranked[:budget])
    return kept, dropped


def normalize_bandit(
    issues: list[BanditIssue], src: Path, check: Callable[[], None] | None = None
) -> list[FindingDraft]:
    """FindingDrafts for `issues`. Output is bounded (MAX_FINDINGS_PER_RULE_FILE per rule and
    file, MAX_FINDINGS_PER_SCAN overall, plus one meta note when something was dropped) and each
    source file is read once. `check` (the pipeline's cancel check) runs every CHECK_EVERY items."""
    rel_cache: dict[str, tuple[str, bool]] = {}
    rels: list[tuple[str, bool]] = []
    for issue in issues:
        if issue.filename not in rel_cache:
            rel_cache[issue.filename] = _relativise(issue.filename, src)
        rels.append(rel_cache[issue.filename])
    keep, dropped = cap_by_rule_file(
        [(issue.test_id, rels[i][0]) for i, issue in enumerate(issues)],
        [BANDIT_SEVERITY.get(issue.severity, "info") for issue in issues],
        budget=MAX_FINDINGS_PER_SCAN,
        check=check,
    )

    ranges: dict[str, list[tuple[int, int]]] = {}
    for i in keep:
        rel, outside = rels[i]
        if issues[i].line_number > 0 and rel and not outside:
            lines = [n for n in issues[i].line_range if n > 0] or [issues[i].line_number]
            ranges.setdefault(rel, []).append((min(lines), max(lines)))
    contexts: dict[str, list[list[str]]] = {}
    for n, (rel, rel_ranges) in enumerate(ranges.items()):
        if check is not None and n % CHECK_EVERY == 0:
            check()
        contexts[rel] = read_contexts(src, rel, rel_ranges)
    cursor: dict[str, int] = {}

    drafts: list[FindingDraft] = []
    for n, i in enumerate(keep):
        if check is not None and n % CHECK_EVERY == 0:
            check()
        issue = issues[i]
        rel, outside = rels[i]
        stripped = strip_bandit_prefixes(issue.code)
        snippet = "\n".join(
            _truncate(line, _MAX_LINE_CHARS) for line in stripped[:_SNIPPET_MAX_LINES]
        )
        code_line = (_line_at(issue.code, issue.line_number) or snippet)[:_MAX_LINE_CHARS]
        category = category_for_bandit(issue.test_id, issue.cwe_id, code_line)
        severity = BANDIT_SEVERITY.get(issue.severity, "info")
        if issue.test_id == "B311" and not b311_context_matches(code_line):
            severity = "info"
        confidence = BANDIT_CONFIDENCE.get(issue.confidence, "low")
        if LOW_CONFIDENCE_PATH.search(rel):
            confidence = lower_confidence(confidence)

        line_start: int | None = None
        line_end: int | None = None
        context: list[str] = []
        if issue.line_number > 0:
            lines = [n for n in issue.line_range if n > 0] or [issue.line_number]
            line_start, line_end = min(lines), max(lines)
            if rel and not outside:
                pos = cursor.get(rel, 0)
                cursor[rel] = pos + 1
                context = contexts[rel][pos]

        if issue.test_name == "blacklist":
            title = _first_clause(issue.text)
        else:
            title = humanise(issue.test_name)
        title = title or issue.test_id or "Bandit finding"

        remediation = issue.text
        if issue.more_info:
            remediation = f"{issue.text}\n\nSee: {issue.more_info}"
        evidence: dict = {
            "tool": "bandit",
            "test_id": issue.test_id,
            "more_info": issue.more_info,
        }
        if outside:
            evidence["path_outside_src"] = True
        drafts.append(
            FindingDraft(
                category=str(category),
                title=title,
                severity=severity,
                confidence=confidence,
                cwe=f"CWE-{issue.cwe_id}" if issue.cwe_id else None,
                owasp=CATEGORY_META[category]["owasp"] or None,
                file=rel or None,
                line_start=line_start,
                line_end=line_end,
                snippet=snippet,
                context=context,
                evidence=evidence,
                remediation=remediation,
                source_tool="bandit",
                rule_id=issue.test_id,
                severity_static=severity,
            )
        )
    if dropped:
        drafts.append(_limit_note(dropped, len(drafts)))
    return drafts


# --- Semgrep ---------------------------------------------------------------------------------

SEMGREP_SEVERITY = {
    "ERROR": "high",
    "WARNING": "medium",
    "INFO": "low",
    "CRITICAL": "critical",
    "HIGH": "high",
    "MEDIUM": "medium",
    "LOW": "low",
}  # anything else -> "low"
EVIDENCE_STR_MAX = 300
REMEDIATION_MAX = 2000
_OWASP_2021 = re.compile(r"A\d\d:2021")
_OWASP_ANY = re.compile(r"A\d\d:\d{4}")
_CWE_TOKEN = re.compile(r"CWE-\d+", re.IGNORECASE)
_CONFIDENCE_LEVELS = frozenset({"high", "medium", "low"})
_EVIDENCE_META_KEYS = (
    "cwe",
    "owasp",
    "confidence",
    "likelihood",
    "impact",
    "subcategory",
    "technology",
    "references",
    "source",
)


@dataclass
class SemgrepNormalized:
    drafts: list[FindingDraft]
    results_raw: int
    results_kept: int  # drafts excluding the limit note
    dropped: dict[str, int]  # {"non_security", "positive_marker", "targeted", "capped"}
    unresolved: list[str]  # rule ids strip_config_prefix could not resolve (diagnostics)


def semgrep_title(rule_id: str) -> str:
    """Humanised last id segment (a repeated final segment is the same text)."""
    last = rule_id.rsplit(".", 1)[-1].replace("-", "_")
    return humanise(last) if last.strip("_") else (rule_id or "Semgrep finding")


def _as_list(value: object) -> list:
    if value is None:
        return []
    return list(value) if isinstance(value, list | tuple) else [value]


def _cap_str(value: str) -> str:
    return value if len(value) <= EVIDENCE_STR_MAX else value[: EVIDENCE_STR_MAX - 1] + "…"


def _clean(value: object) -> object:
    """Evidence-safe copy of a metadata value: capped strings, scalars and lists of those."""
    if isinstance(value, str):
        return _cap_str(value)
    if isinstance(value, bool | int | float) or value is None:
        return value
    if isinstance(value, list | tuple):
        return [c for c in (_clean(v) for v in value) if isinstance(c, str | int | float | bool)]
    return None


def _http_urls(raw: object) -> list[str]:
    return [
        u for u in _as_list(raw) if isinstance(u, str) and re.match(r"https?://", u, re.IGNORECASE)
    ]


def _semgrep_severity(result: SemgrepResult) -> str:
    raw = result.severity
    if not isinstance(raw, str) or not raw:
        raw = result.metadata.get("severity")
    return SEMGREP_SEVERITY.get(raw.upper(), "low") if isinstance(raw, str) else "low"


def _semgrep_confidence(metadata: dict, rel: str) -> str:
    raw = metadata.get("confidence")
    level = raw.lower() if isinstance(raw, str) and raw.lower() in _CONFIDENCE_LEVELS else "medium"
    if "audit" in [s for s in _as_list(metadata.get("subcategory")) if isinstance(s, str)]:
        level = lower_confidence(level)
    if LOW_CONFIDENCE_PATH.search(rel):
        level = lower_confidence(level)
    return level


def _semgrep_cwe(metadata: dict) -> str | None:
    numbers = parse_cwes(metadata.get("cwe"))
    return f"CWE-{numbers[0]}" if numbers else None


def _semgrep_owasp(metadata: dict, category: Category) -> str | None:
    tokens = [t for t in _as_list(metadata.get("owasp")) if isinstance(t, str)]
    for pattern in (_OWASP_2021, _OWASP_ANY):
        for token in tokens:
            found = pattern.search(token)
            if found:
                return found.group(0)
    return CATEGORY_META[category]["owasp"] or None


def _semgrep_remediation(message: str, metadata: dict) -> str:
    text = " ".join(message.split())[:REMEDIATION_MAX]
    urls = _http_urls(metadata.get("references"))
    return f"{text}\n\nSee: {urls[0]}" if urls else text


def _evidence_metadata(metadata: dict) -> dict:
    out: dict = {}
    for key in _EVIDENCE_META_KEYS:
        if key not in metadata:
            continue
        if key == "references":
            value: object = [_cap_str(u) for u in _http_urls(metadata[key])[:3]]
        elif key == "technology":
            value = _clean(_as_list(metadata[key])[:5])
        else:
            value = _clean(metadata[key])
        if value is not None:
            out[key] = value
    return out


def normalize_semgrep(
    output: SemgrepOutput,
    src: Path,
    ruleset: RuleSet,
    *,
    overrides: Overrides,
    selected: list[str] | None = None,
    budget: int = MAX_FINDINGS_PER_SCAN,
    check: Callable[[], None] | None = None,
) -> SemgrepNormalized:
    """FindingDrafts for Semgrep results (spec 6.3). Filters (6.1) run before the cap; the cap is
    shared with the other scanners through `budget` (the room left in the per-scan limit)."""
    results = output.results
    dropped = {"non_security": 0, "positive_marker": 0, "targeted": 0, "capped": 0}
    config_dirs = [path.parent for path in ruleset.configs]
    unresolved: list[str] = []
    seen_unresolved: set[str] = set()
    rel_cache: dict[str, tuple[str, bool]] = {}

    # (result, rule id, unresolved, rel, outside, category, mapped_by) of every result that
    # survives the filters
    survivors: list[tuple[SemgrepResult, str, bool, str, bool, Category, str]] = []
    for n, result in enumerate(results):
        if check is not None and n % CHECK_EVERY == 0:
            check()
        rule_id, is_unresolved = strip_config_prefix(
            result.check_id, ruleset.known_ids, config_dirs
        )
        if is_unresolved and rule_id not in seen_unresolved:
            seen_unresolved.add(rule_id)
            unresolved.append(rule_id)
        metadata = result.metadata if isinstance(result.metadata, dict) else {}
        reason = drop_reason(rule_id, metadata)
        if reason is not None:
            dropped[reason] += 1
            continue
        category, mapped_by = category_for_semgrep(rule_id, metadata, overrides)
        if selected is not None and category != Category.meta and str(category) not in selected:
            dropped["targeted"] += 1
            continue
        if result.path not in rel_cache:
            rel_cache[result.path] = _relativise(result.path, src)
        rel, outside = rel_cache[result.path]
        survivors.append((result, rule_id, is_unresolved, rel, outside, category, mapped_by))

    keep, capped = cap_by_rule_file(
        [(s[1], s[3]) for s in survivors],
        [_semgrep_severity(s[0]) for s in survivors],
        budget=budget,
        check=check,
    )
    dropped["capped"] = sum(capped.values())

    ranges: dict[str, list[tuple[int, int]]] = {}
    for i in keep:
        result, _, _, rel, outside, _, _ = survivors[i]
        if result.start_line > 0 and rel and not outside:
            end = max(result.end_line, result.start_line)
            ranges.setdefault(rel, []).append((result.start_line, end))
    contexts: dict[str, list[list[str]]] = {}
    for n, (rel, rel_ranges) in enumerate(ranges.items()):
        if check is not None and n % CHECK_EVERY == 0:
            check()
        contexts[rel] = read_contexts(src, rel, rel_ranges)
    cursor: dict[str, int] = {}

    drafts: list[FindingDraft] = []
    for n, i in enumerate(keep):
        if check is not None and n % CHECK_EVERY == 0:
            check()
        result, rule_id, is_unresolved, rel, outside, category, mapped_by = survivors[i]
        metadata = result.metadata if isinstance(result.metadata, dict) else {}
        severity = _semgrep_severity(result)

        line_start: int | None = None
        line_end: int | None = None
        context: list[str] = []
        snippet = ""
        if result.start_line > 0:
            line_start = result.start_line
            line_end = max(result.end_line, result.start_line)
            if rel and not outside:
                pos = cursor.get(rel, 0)
                cursor[rel] = pos + 1
                context = contexts[rel][pos]
                offset = line_start - max(1, line_start - 10)
                snippet = "\n".join(
                    context[offset : offset + min(line_end - line_start + 1, _SNIPPET_MAX_LINES)]
                )

        evidence: dict = {
            "tool": "semgrep",
            "rule_id": rule_id,
            "pack": ruleset.pack_of.get(rule_id),
            "mapped_by": mapped_by,
            "message": _cap_str(" ".join(result.message.split())),
            "start_col": result.start_col,
            "end_col": result.end_col,
            "metadata": _evidence_metadata(metadata),
        }
        if is_unresolved:
            evidence["rule_id_unresolved"] = True
        if outside:
            evidence["path_outside_src"] = True
        drafts.append(
            FindingDraft(
                category=str(category),
                title=semgrep_title(rule_id),
                severity=severity,
                confidence=_semgrep_confidence(metadata, rel),
                cwe=_semgrep_cwe(metadata),
                owasp=_semgrep_owasp(metadata, category),
                file=rel or None,
                line_start=line_start,
                line_end=line_end,
                snippet=snippet,
                context=context,
                evidence=evidence,
                remediation=_semgrep_remediation(result.message, metadata),
                source_tool="semgrep",
                rule_id=rule_id,
                severity_static=severity,
            )
        )
    kept = len(drafts)
    if capped:
        drafts.append(_limit_note(capped, kept, tool="semgrep"))
    return SemgrepNormalized(
        drafts=drafts,
        results_raw=len(results),
        results_kept=kept,
        dropped=dropped,
        unresolved=unresolved,
    )
