"""One analyzer run over an extracted upload (spec §5–§7): corpus, frameworks, routes, detectors.

``analyze`` is pure and in-process testable; ``__main__`` runs it in the hardened child. It reads
upload files only through ``corpus`` (and, for framework markers in files the corpus does not
hold, a capped read of their first ``UNSUPPORTED_SCAN_BYTES``); nothing is imported or executed.
"""

from __future__ import annotations

import os
import stat
import sys
import time
from collections import Counter
from collections.abc import Callable
from pathlib import Path

from app.analyzers import limits
from app.analyzers.configscan import is_config_file, read_config
from app.analyzers.corpus import Corpus, build_corpus
from app.analyzers.detect import AppRoot, detect
from app.analyzers.detectors import DetectorInput, api_auth, exposure, mfa, rate_limit, session
from app.analyzers.guards import scan_edge
from app.analyzers.model import (
    AnalyzerOutput,
    App,
    ConfigFlag,
    Manifest,
    RawFinding,
    Route,
    Site,
    assign_route_ids,
)
from app.analyzers.routes import Adapter, django, express, fastapi, flask, nextjs, nuxt, sveltekit

ADAPTERS: dict[str, Adapter] = {
    "flask": flask.adapt,
    "fastapi": fastapi.adapt,
    "django": django.adapt,
    "express": express.adapt,
    "nextjs": nextjs.adapt,
    "sveltekit": sveltekit.adapt,
    "nuxt": nuxt.adapt,
}

Detector = Callable[[DetectorInput], list[RawFinding]]
DETECTORS: tuple[tuple[str, Detector, tuple[str, ...]], ...] = (
    ("rate_limit", rate_limit.run, rate_limit.RULE_IDS),
    ("mfa", mfa.run, mfa.RULE_IDS),
    ("api_auth", api_auth.run, api_auth.RULE_IDS),
    ("session", session.run, session.RULE_IDS),
    ("exposure", exposure.run, exposure.RULE_IDS),
)

SKIP_REASONS = ("too_large_for_analysis", "minified", "max_files", "total_bytes")
PARSE_FAILED_MIN = 3
PARSE_FAILED_RATIO = 0.02
_FINDING_RULES_MAX = 10


class _Deadline:
    """The soft deadline: sticky once passed."""

    def __init__(self, clock: Callable[[], float], seconds: float) -> None:
        self._clock = clock
        self._at = clock() + seconds
        self.passed = False

    def __call__(self) -> bool:
        if not self.passed and self._clock() >= self._at:
            self.passed = True
        return self.passed


def _head(root: Path | None, rel: str) -> str | None:
    """The first ``UNSUPPORTED_SCAN_BYTES`` of a regular file under ``root``, else None."""
    if root is None:
        return None
    try:
        path = (root / rel).resolve(strict=True)
        if not path.is_relative_to(root) or not stat.S_ISREG(os.stat(path).st_mode):
            return None
        with open(path, "rb") as fh:
            data = fh.read(limits.UNSUPPORTED_SCAN_BYTES)
    except (OSError, RuntimeError, ValueError):  # RuntimeError: a symlink loop on resolve()
        return None
    return data.decode("utf-8", errors="replace").removeprefix("\ufeff")


def _reader(src: Path, corpus: Corpus, stop: Callable[[], bool]) -> Callable[[str], str | None]:
    """Corpus text, else the head of any other readable file (none once the deadline passed)."""
    try:
        root: Path | None = src.resolve(strict=True)
    except (OSError, RuntimeError):
        root = None

    def read(rel: str) -> str | None:
        text = corpus.texts.get(rel)
        if text is not None:
            return text
        return None if stop() else _head(root, rel)

    return read


def _dir(rel: str) -> str:
    return rel.rsplit("/", 1)[0] if "/" in rel else "."


def _dockerfile_dirs(manifest: Manifest) -> set[str]:
    return {
        _dir(rel)
        for rel in (f.rel.replace("\\", "/") for f in manifest.files)
        if rel.rsplit("/", 1)[-1] == "Dockerfile"
    }


def _has_dockerfile(root: str, docker_dirs: set[str]) -> bool:
    """A ``Dockerfile`` in ``root`` or in an ancestor of it, up to the upload root."""
    d = root.strip("/") or "."
    while True:
        if d in docker_dirs:
            return True
        if d == ".":
            return False
        d = _dir(d)


def _config_flags(corpus: Corpus, counter: Counter) -> tuple[list[ConfigFlag], set[str]]:
    """Every config flag, and the config files read to completion (R50: those may resolve
    their old findings, I7). Bounded by the corpus: one pass over the files it read."""
    flags: list[ConfigFlag] = []
    complete: set[str] = set()
    for rel in sorted(corpus.texts):
        if is_config_file(rel):
            found, done = read_config(rel, corpus.texts[rel], counter)
            flags.extend(found)
            if done:
                complete.add(rel)
    return flags, complete


def _under(rel: str, root: str) -> bool:
    root = root.strip("/")
    return root in (".", "") or rel == root or rel.startswith(root + "/")


def _rechecked(
    corpus: Corpus, config_read: set[str], apps: list[App], failed: list[AppRoot]
) -> set[str]:
    """``corpus.rechecked()`` and the config files read to completion, less what a failed
    adapter may have owned: every file under its root, its entry file, and (since imports can
    resolve from the upload root) every file under no surviving app's root. Dropping too much
    only keeps old findings open."""
    files = corpus.rechecked() | config_read
    if not failed:
        return files
    return {
        rel
        for rel in files
        if not any(_under(rel, f.root) or rel == f.entry_file for f in failed)
        and any(_under(rel, a.root) for a in apps)
    }


def _selected(manifest: Manifest) -> set[str] | None:
    return None if manifest.selected is None else set(manifest.selected)


def analyze(
    src: Path, manifest: Manifest, *, clock: Callable[[], float] = time.monotonic
) -> AnalyzerOutput:
    """The full analyzer document for ``src`` (spec §7.3), stopping new work at the soft
    deadline (``manifest.limits["soft_deadline_s"]``) and keeping what was done by then."""
    deadline = _Deadline(
        clock, float(manifest.limits.get("soft_deadline_s", limits.ANALYZER_SOFT_DEADLINE_S))
    )
    counter: Counter = Counter()
    corpus = build_corpus(src, manifest.files, stop=deadline, counter=counter)
    detected = detect(manifest.files, _reader(src, corpus, deadline), counter)
    edge = scan_edge(corpus.texts, counter)

    docker_dirs = _dockerfile_dirs(manifest)
    apps: list[App] = []
    routes: list[Route] = []
    sites: list[Site] = []
    failed_apps: list[AppRoot] = []
    for i, root in enumerate(detected.apps):
        if i > 0 and deadline():
            break
        # One app's adapter failing (a RecursionError on a too-deep input, a MemoryError, a
        # bug) costs that app only: the other apps and the detectors still run (I3).
        try:
            result = ADAPTERS[root.framework](root, corpus, edge)
            app = result.app
            app.has_dockerfile = _has_dockerfile(app.root, docker_dirs)
            app.mfa_markers, app.idp = mfa.app_markers(app, corpus)
        except Exception:  # RecursionError and MemoryError included
            counter["adapter_failed"] += 1
            failed_apps.append(root)
            continue
        apps.append(app)
        routes.extend(result.routes)
        sites.extend(result.sites)

    entry = {a.id: a.entry_file for a in apps}
    routes.sort(key=lambda r: (entry.get(r.app_id, ""), r.path, r.methods[0] if r.methods else ""))
    routes_total = len(routes)
    truncated = routes_total > limits.MAX_ROUTES
    routes = routes[: limits.MAX_ROUTES]
    assign_route_ids(routes)
    per_app = Counter(r.app_id for r in routes)
    for app in apps:
        app.routes = per_app[app.id]

    selected = _selected(manifest)
    config, config_read = _config_flags(corpus, counter)
    inp = DetectorInput(
        apps=apps,
        routes=routes,
        sites=sites,
        config=config,
        corpus=corpus,
        edge=edge,
    )
    findings: list[RawFinding] = []
    ran: set[str] = set()
    for category, run, rule_ids in DETECTORS:
        if selected is not None and category not in selected:
            continue
        if deadline():
            break
        try:
            found = run(inp)
        except Exception:  # RecursionError and MemoryError included: this detector only
            counter["detector_failed"] += 1
            continue
        findings.extend(found)
        ran.update(rule_ids)

    by_route: dict[str, set[str]] = {}
    for f in findings:
        for rid in f.route_ids:
            by_route.setdefault(rid, set()).add(f.rule_id)
    for r in routes:
        r.finding_rules = sorted(by_route.get(r.id, ()))[:_FINDING_RULES_MAX]

    soft_deadline = deadline.passed or bool(counter["soft_deadline"])
    truncated = truncated or soft_deadline
    files_parsed = len(set(corpus.py) | set(corpus.js))
    parse_failed = len(corpus.failed)
    too_many_failed = parse_failed > max(PARSE_FAILED_MIN, PARSE_FAILED_RATIO * files_parsed)
    failures = counter["adapter_failed"] + counter["detector_failed"]
    status = "partial" if soft_deadline or truncated or too_many_failed or failures else "ran"

    stats = {
        "files_considered": sum(
            1 for f in {m.rel for m in manifest.files} if limits.is_candidate(f)
        ),
        "files_parsed": files_parsed,
        "parse_failed": parse_failed,
        "files_skipped": {k: counter[f"files_skipped.{k}"] for k in SKIP_REASONS},
        "regex_timeouts": counter["regex_timeouts"],
        "frameworks": dict(Counter(a.framework for a in apps)),
        "unsupported": {u["key"]: u["files"] for u in detected.unsupported},
        "routes_total": routes_total,
        "detectors": dict(Counter(f.rule_id for f in findings)),
        "detectors_ran": sorted(ran),
        "rechecked": sorted(_rechecked(corpus, config_read, apps, failed_apps)),
        "soft_deadline": soft_deadline,
        "app_module_file": getattr(sys.modules.get("app"), "__file__", None),
    }
    return AnalyzerOutput(
        status=status,
        truncated=truncated,
        apps=apps,
        routes=routes,
        unsupported=list(detected.unsupported),
        edge=edge.to_json(),
        findings=findings,
        stats=stats,
    )
