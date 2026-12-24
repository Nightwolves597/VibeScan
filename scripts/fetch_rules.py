#!/usr/bin/env python3
"""Download the Semgrep registry packs VibeScan uses into backend/rules/vendor (git-ignored).

Standard library only (runs during setup). The Semgrep Rules License v1.0 forbids redistribution,
so the packs are fetched on each machine and never committed. Exit codes: 0 ok, 1 --check failed,
2 network failure or a download that is not a Semgrep rules file (setup treats 2 as a non-fatal
warning; the vendored files stay as they were).
"""

import argparse
import hashlib
import http.client
import json
import os
import re
import sys
import tempfile
import urllib.error
import urllib.request
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
DEFAULT_DEST = REPO_ROOT / "backend" / "rules" / "vendor"
DEFAULT_OVERRIDES = REPO_ROOT / "backend" / "rules" / "semgrep_overrides.yaml"
# Languages whose unmapped rules fail `--check --mapping`; other languages are reported as info.
SUPPORTED_LANGUAGES = frozenset(
    {
        "python", "javascript", "typescript", "js", "ts", "php", "ruby", "go", "java", "kotlin",
        "kt", "generic", "regex", "yaml", "json", "dockerfile", "html", "bash", "sh",
    }
)  # fmt: skip
PACKS = (
    ("default", "https://semgrep.dev/c/p/default"),
    ("nodejsscan", "https://semgrep.dev/c/p/nodejsscan"),
)
LICENSE_TEXT = """The YAML files in this directory were downloaded from the Semgrep Registry
(https://semgrep.dev/r) by scripts/fetch_rules.py at setup time.

They are licensed under the Semgrep Rules License v1.0:
https://semgrep.dev/legal/rules-license

That license does not permit redistribution, so VibeScan never commits or ships these files;
every installation fetches its own copy. VibeScan's own rules live in backend/rules/custom (MIT).
"""
_RULE_START = re.compile(r"^(\s*)-\s+id:\s*(\S+)\s*$")
_RULES_KEY = re.compile(r"^rules:\s*$")


class NetworkError(Exception):
    pass


class NotRulesError(Exception):
    pass


def download(url: str, timeout: float = 120) -> bytes:
    req = urllib.request.Request(
        url, headers={"User-Agent": "vibescan-setup/1.0", "Accept": "text/yaml, text/plain, */*"}
    )
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:  # noqa: S310 - fixed https URLs
            data = resp.read()
    except urllib.error.URLError as exc:  # HTTPError is a subclass
        raise NetworkError(f"{url}: {getattr(exc, 'reason', exc)}") from exc
    except http.client.HTTPException as exc:  # IncompleteRead, RemoteDisconnected, BadStatusLine
        raise NetworkError(f"{url}: {type(exc).__name__} {exc}".strip()) from exc
    except (OSError, TimeoutError) as exc:
        raise NetworkError(f"{url}: {exc}") from exc
    if not data or not data.strip():
        raise NetworkError(f"{url}: empty response")
    return data


def validate_pack(name: str, text: str) -> None:
    """Raise NotRulesError unless `text` is a Semgrep rules file: its first YAML line is the
    top-level `rules:` key, followed by at least one `- id:` rule (a captive portal or error page
    is HTML, not that)."""
    text = text.lstrip("\ufeff")
    first = next(
        (ln for ln in text.splitlines() if ln.strip() and not ln.lstrip().startswith("#")), ""
    )
    _, rules = split_rules(text)
    if not rules or not _RULES_KEY.match(first):
        head = " ".join(text.split())[:60]
        raise NotRulesError(
            f"the download for pack '{name}' is not a Semgrep rules file "
            f"(no top-level `rules:` list; starts with: {head!r}). "
            "A captive portal or proxy may be answering instead of semgrep.dev"
        )


def split_rules(text: str) -> tuple[str, list[tuple[str, str]]]:
    """Split a registry YAML into (header, [(rule_id, block_text)]) without a YAML parser.

    A rule starts at a line `- id: <name>` at the indentation of the first such line; deeper
    `- id:` lines (inside metadata) belong to the enclosing rule.
    """
    header: list[str] = []
    rules: list[tuple[str, str]] = []
    indent: str | None = None
    current_id: str | None = None
    current: list[str] = []
    for line in text.splitlines(keepends=True):
        m = _RULE_START.match(line)
        if m and (indent is None or m.group(1) == indent):
            if current_id is not None:
                rules.append((current_id, "".join(current)))
            indent = m.group(1)
            current_id = m.group(2).strip("'\"")
            current = [line]
        elif current_id is None:
            header.append(line)
        else:
            current.append(line)
    if current_id is not None:
        rules.append((current_id, "".join(current)))
    return "".join(header), rules


def join_rules(header: str, rules: list[tuple[str, str]]) -> str:
    return header + "".join(block for _, block in rules)


def dedupe_packs(packs: list[tuple[str, str]]) -> tuple[dict[str, str], dict[str, int]]:
    seen: set[str] = set()
    texts: dict[str, str] = {}
    counts: dict[str, int] = {}
    for name, text in packs:
        header, rules = split_rules(text)
        kept = [(rid, block) for rid, block in rules if rid not in seen]
        seen.update(rid for rid, _ in kept)
        texts[name] = join_rules(header, kept)
        counts[name] = len(kept)
    return texts, counts


def atomic_write(path: Path, data: bytes) -> None:
    """Write `data` to `path` via a temp file in the same directory and os.replace."""
    fd, tmp = tempfile.mkstemp(dir=path.parent, prefix=f".{path.name}.", suffix=".tmp")
    try:
        with os.fdopen(fd, "wb") as fh:
            fh.write(data)
        os.replace(tmp, path)
    except BaseException:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise


def write_vendor(
    dest: Path, texts: dict[str, str], counts: dict[str, int], urls: dict[str, str]
) -> dict:
    dest.mkdir(parents=True, exist_ok=True)
    fetched_at = datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")
    manifest: dict = {"packs": {}}
    for name, text in texts.items():
        path = dest / f"{name}.yaml"
        data = text.encode("utf-8")
        atomic_write(path, data)
        manifest["packs"][name] = {
            "url": urls[name],
            "sha256": hashlib.sha256(data).hexdigest(),
            "rules": counts[name],
            "fetched_at": fetched_at,
        }
    atomic_write(dest / "LICENSE.txt", LICENSE_TEXT.encode("utf-8"))
    atomic_write(dest / "manifest.json", (json.dumps(manifest, indent=2) + "\n").encode("utf-8"))
    return manifest


def check(dest: Path) -> list[str]:
    manifest_path = dest / "manifest.json"
    if not manifest_path.is_file():
        return ["manifest.json is missing (run scripts/fetch_rules.py)"]
    try:
        manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
        packs = manifest["packs"]
    except (ValueError, KeyError, TypeError):
        return ["manifest.json is not valid (run scripts/fetch_rules.py again)"]
    problems: list[str] = []
    for name, _url in PACKS:
        entry = packs.get(name)
        path = dest / f"{name}.yaml"
        if not isinstance(entry, dict):
            problems.append(f"{name} is missing from manifest.json")
            continue
        if not path.is_file():
            problems.append(f"{path.name} is missing")
            continue
        digest = hashlib.sha256(path.read_bytes()).hexdigest()
        if digest != entry.get("sha256"):
            problems.append(f"sha256 mismatch for {path.name} (file changed since it was fetched)")
        _, rules = split_rules(path.read_text(encoding="utf-8"))
        if not rules or len(rules) != entry.get("rules"):
            problems.append(
                f"{path.name} holds {len(rules)} rules, manifest says {entry.get('rules')}"
            )
    if not (dest / "LICENSE.txt").is_file():
        problems.append("LICENSE.txt is missing")
    return problems


@dataclass
class MappingReport:
    steps: dict[str, int]  # every MAPPED_BY step, 0 when unused
    residual: list[tuple[str, list[str], str]]  # (rule id, languages, first CWE text or "")
    info: list[tuple[str, list[str], str]]  # uncategorised, languages we do not support


def _mapping_imports():
    """Import PyYAML and the backend mapping module; only the mapping code path needs them."""
    backend = str(REPO_ROOT / "backend")
    if not sys.path or sys.path[0] != backend:
        sys.path.insert(0, backend)
    import yaml

    from app.findings import semgrep_map

    return yaml, semgrep_map


def _first_cwe(raw: object) -> str:
    first = raw[0] if isinstance(raw, list) and raw else raw
    return " ".join(first.split()) if isinstance(first, str) else ""


def mapping_report(dest: Path, overrides: Path = DEFAULT_OVERRIDES) -> MappingReport:
    """Run the category mapping over every vendored rule (never prints or keeps a rule body)."""
    yaml, semgrep_map = _mapping_imports()
    loader = getattr(yaml, "CSafeLoader", yaml.SafeLoader)
    table = semgrep_map.load_overrides(overrides)
    steps = dict.fromkeys(semgrep_map.MAPPED_BY, 0)
    residual: list[tuple[str, list[str], str]] = []
    info: list[tuple[str, list[str], str]] = []
    for name, _url in PACKS:
        path = dest / f"{name}.yaml"
        if not path.is_file():
            continue
        data = yaml.load(path.read_text(encoding="utf-8"), Loader=loader)
        rules = data.get("rules") if isinstance(data, dict) else None
        for rule in rules or []:
            if not isinstance(rule, dict) or not isinstance(rule.get("id"), str):
                continue
            rule_id = rule["id"]
            metadata = rule.get("metadata")
            metadata = metadata if isinstance(metadata, dict) else {}
            # drop_reason keeps `category: security` (or absent) and skips positive markers.
            if semgrep_map.drop_reason(rule_id, metadata) is not None:
                continue
            category, step = semgrep_map.category_for_semgrep(rule_id, metadata, table)
            steps[step] += 1
            if step != "none":
                continue
            raw_langs = rule.get("languages")
            langs = [str(x) for x in raw_langs] if isinstance(raw_langs, list) else []
            entry = (rule_id, langs, _first_cwe(metadata.get("cwe")))
            supported = any(lang in SUPPORTED_LANGUAGES for lang in langs)
            (residual if supported else info).append(entry)
    return MappingReport(steps, residual, info)


def emit_overrides(report: MappingReport) -> str:
    """One `<id>: uncategorised  # <CWE text>` line per residual rule, ready to edit."""
    return "".join(f"{rid}: uncategorised  # {cwe}\n" for rid, _langs, cwe in report.residual)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--check", action="store_true", help="validate the vendored packs only")
    parser.add_argument("--dest", default=str(DEFAULT_DEST), help="target directory")
    parser.add_argument(
        "--mapping", action="store_true", help="with --check: fail on unmapped rules (needs PyYAML)"
    )
    parser.add_argument(
        "--emit-overrides", action="store_true", help="print override lines for unmapped rules"
    )
    parser.add_argument("--overrides", default=str(DEFAULT_OVERRIDES), help="overrides file")
    args = parser.parse_args(argv)
    if args.mapping and not args.check:
        parser.error("--mapping needs --check")
    dest = Path(args.dest)
    if args.check or args.emit_overrides:
        problems = check(dest) if args.check else []
        for problem in problems:
            print(f"[fetch_rules] {problem}", file=sys.stderr)
        if args.emit_overrides:
            sys.stdout.write(emit_overrides(mapping_report(dest, Path(args.overrides))))
            return 1 if problems else 0
        residual = False
        if args.mapping:
            report = mapping_report(dest, Path(args.overrides))
            counts = " ".join(f"{step}={n}" for step, n in report.steps.items())
            print(f"[fetch_rules] mapping: {counts}")
            for rid, langs, _cwe in report.residual:
                print(f"[fetch_rules] uncategorised: {rid} ({', '.join(langs)})")
            for rid, langs, _cwe in report.info:
                print(f"[fetch_rules] info: uncategorised {rid} ({', '.join(langs)})")
            residual = bool(report.residual)
        if not problems and not residual:
            print(f"[fetch_rules] OK: {dest}")
        return 1 if problems or residual else 0
    downloaded: list[tuple[str, str]] = []
    try:
        for name, url in PACKS:
            print(f"[fetch_rules] downloading {url}", flush=True)
            text = download(url).decode("utf-8", errors="replace")
            validate_pack(name, text)  # before anything is written
            downloaded.append((name, text))
    except NetworkError as exc:
        print(f"[fetch_rules] network failure: {exc}", file=sys.stderr)
        print("[fetch_rules] vendored rules unchanged; re-run setup when online", file=sys.stderr)
        return 2
    except NotRulesError as exc:
        print(f"[fetch_rules] {exc}", file=sys.stderr)
        print("[fetch_rules] vendored rules unchanged; re-run setup when online", file=sys.stderr)
        return 2
    texts, counts = dedupe_packs(downloaded)
    write_vendor(dest, texts, counts, dict(PACKS))
    for name, _url in PACKS:
        print(f"[fetch_rules] {name}: {counts[name]} rules -> {dest / (name + '.yaml')}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
