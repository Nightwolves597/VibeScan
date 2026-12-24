"""Parsers for scanner output files. Pure functions over bytes; never touch the workspace."""

import json
from dataclasses import dataclass


@dataclass
class BanditIssue:
    test_id: str
    test_name: str
    severity: str
    confidence: str
    text: str
    filename: str
    line_number: int
    line_range: list[int]
    code: str
    cwe_id: int | None
    more_info: str


def _int(raw: object, default: int | None) -> int | None:
    if isinstance(raw, bool):
        return default
    if isinstance(raw, int):
        return raw
    if isinstance(raw, str):
        try:
            return int(raw)
        except (TypeError, ValueError):
            return default
    return default


def _cwe_id(raw: object) -> int | None:
    if isinstance(raw, bool):
        return None
    if isinstance(raw, dict):
        return _int(raw.get("id"), None)
    return _int(raw, None)


def parse_bandit_json(data: bytes) -> tuple[list[BanditIssue], list[str]]:
    issues, errors, _ = parse_bandit_output(data)
    return issues, errors


def parse_bandit_output(data: bytes) -> tuple[list[BanditIssue], list[str], set[str]]:
    """(issues, error messages, filenames Bandit reported an error for, as Bandit spelled them)."""
    try:
        doc = json.loads(data.decode("utf-8-sig", errors="replace"))
    except (ValueError, RecursionError) as exc:
        raise ValueError("bandit output is not valid JSON") from exc
    if not isinstance(doc, dict):
        raise ValueError("bandit output is not valid JSON")

    errors: list[str] = []
    issues: list[BanditIssue] = []
    error_files: set[str] = set()

    results: list = []
    if "results" in doc:
        if isinstance(doc["results"], list):
            results = doc["results"]
        else:
            errors.append("bandit output: results is not a list")

    for i, raw in enumerate(results):
        if not isinstance(raw, dict):
            errors.append(f"result[{i}]: not an object")
            continue
        line_number = _int(raw.get("line_number"), 0) or 0
        raw_range = raw.get("line_range")
        parsed_range = [_int(n, None) for n in raw_range] if isinstance(raw_range, list) else []
        line_range = [n for n in parsed_range if n is not None]
        if not line_range:
            line_range = [line_number]
        test_id = str(raw.get("test_id") or "")
        issues.append(
            BanditIssue(
                test_id=test_id,
                test_name=str(raw.get("test_name") or test_id),
                severity=str(raw.get("issue_severity") or "UNDEFINED").upper(),
                confidence=str(raw.get("issue_confidence") or "UNDEFINED").upper(),
                text=str(raw.get("issue_text") or ""),
                filename=str(raw.get("filename") or ""),
                line_number=line_number,
                line_range=line_range,
                code=str(raw.get("code") or ""),
                cwe_id=_cwe_id(raw.get("issue_cwe")),
                more_info=str(raw.get("more_info") or ""),
            )
        )

    if "errors" in doc:
        if isinstance(doc["errors"], list):
            for i, e in enumerate(doc["errors"]):
                if isinstance(e, dict):
                    errors.append(f"{e.get('filename', '?')}: {e.get('reason', 'unknown error')}")
                    if isinstance(e.get("filename"), str) and e["filename"]:
                        error_files.add(e["filename"])
                else:
                    errors.append(f"errors[{i}]: not an object")
        else:
            errors.append("bandit output: errors is not a list")
    return issues, errors, error_files


@dataclass(frozen=True)
class SemgrepResult:
    check_id: str
    path: str
    start_line: int
    start_col: int
    end_line: int
    end_col: int
    severity: str
    message: str
    metadata: dict


@dataclass(frozen=True)
class SemgrepError:
    code: int | None
    level: str
    types: tuple[str, ...]
    message: str
    path: str | None


@dataclass(frozen=True)
class SemgrepOutput:
    results: list[SemgrepResult]
    errors: list[SemgrepError]
    scanned: list[str]
    version: str | None
    skipped_results: int  # malformed results that were skipped


def _semgrep_result(raw: object) -> SemgrepResult | None:
    """One result, or None when it lacks a str check_id, a str path or an int start line.

    `extra.lines` and `extra.fingerprint` are never read: Semgrep OSS writes "requires login".
    """
    if not isinstance(raw, dict):
        return None
    check_id, path = raw.get("check_id"), raw.get("path")
    if not isinstance(check_id, str) or not isinstance(path, str):
        return None
    start = raw.get("start") if isinstance(raw.get("start"), dict) else {}
    end = raw.get("end") if isinstance(raw.get("end"), dict) else {}
    start_line = _int(start.get("line"), None)
    if start_line is None:
        return None
    start_col = _int(start.get("col"), 0) or 0
    end_line = _int(end.get("line"), start_line)
    end_col = _int(end.get("col"), start_col)
    extra = raw.get("extra") if isinstance(raw.get("extra"), dict) else {}
    metadata = extra.get("metadata") if isinstance(extra.get("metadata"), dict) else {}
    severity = extra.get("severity")
    if not isinstance(severity, str):
        severity = metadata.get("severity")
    return SemgrepResult(
        check_id=check_id,
        path=path,
        start_line=start_line,
        start_col=start_col,
        end_line=end_line if end_line is not None else start_line,
        end_col=end_col if end_col is not None else start_col,
        severity=severity if isinstance(severity, str) else "",
        message=str(extra.get("message") or ""),
        metadata=metadata,
    )


def _semgrep_error(raw: object) -> SemgrepError | None:
    if not isinstance(raw, dict):
        return None
    kind = raw.get("type")
    if isinstance(kind, str):
        types: tuple[str, ...] = (kind,)
    elif isinstance(kind, list):
        types = tuple(item for item in kind if isinstance(item, str))
    else:
        types = ()
    path = raw.get("path")
    return SemgrepError(
        code=_int(raw.get("code"), None),
        level=str(raw.get("level") or ""),
        types=types,
        message=str(raw.get("message") or ""),
        path=path if isinstance(path, str) else None,
    )


def parse_semgrep_json(data: bytes) -> SemgrepOutput:
    try:
        doc = json.loads(data.decode("utf-8-sig", errors="replace"))
    except (ValueError, RecursionError) as exc:
        raise ValueError("semgrep output is not valid JSON") from exc
    if not isinstance(doc, dict):
        raise ValueError("semgrep output is not valid JSON")

    raw_results = doc.get("results")
    results: list[SemgrepResult] = []
    skipped = 0
    for raw in raw_results if isinstance(raw_results, list) else []:
        parsed = _semgrep_result(raw)
        if parsed is None:
            skipped += 1
        else:
            results.append(parsed)

    raw_errors = doc.get("errors")
    errors = [
        e
        for e in (
            _semgrep_error(raw) for raw in (raw_errors if isinstance(raw_errors, list) else [])
        )
        if e is not None
    ]

    paths = doc.get("paths")
    raw_scanned = paths.get("scanned") if isinstance(paths, dict) else None
    scanned = (
        [p for p in raw_scanned if isinstance(p, str)] if isinstance(raw_scanned, list) else []
    )
    version = doc.get("version")
    return SemgrepOutput(
        results=results,
        errors=errors,
        scanned=scanned,
        version=version if isinstance(version, str) else None,
        skipped_results=skipped,
    )
