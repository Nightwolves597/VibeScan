"""Shared detector input and helpers (spec §6.0): confidence steps, spans, route findings."""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass
from typing import TYPE_CHECKING

from app.analyzers.model import FRAMEWORK_LABELS, App, ConfigFlag, RawFinding, Route, Site
from app.analyzers.remediation import route_label
from app.analyzers.textutil import LOW_CONFIDENCE_PATH

if TYPE_CHECKING:
    from app.analyzers.corpus import Corpus
    from app.analyzers.guards import Edge

CONFIDENCES = ("low", "medium", "high")
HANDLER_SPAN_MAX = 15


@dataclass
class DetectorInput:
    apps: list[App]
    routes: list[Route]
    sites: list[Site]
    config: list[ConfigFlag]
    corpus: Corpus
    edge: Edge


def step_down(confidence: str, steps: int = 1) -> str:
    """``confidence`` lowered by ``steps``, never below ``low``."""
    return CONFIDENCES[max(0, CONFIDENCES.index(confidence) - steps)]


def route_confidence(base: str, route: Route) -> str:
    """One step down for test code, one more for a low-confidence route."""
    return step_down(base, int(route.test_code) + int(route.confidence == "low"))


def file_confidence(base: str, rel: str) -> str:
    """One step down for a file on ``LOW_CONFIDENCE_PATH`` (tests, fixtures, examples)."""
    return step_down(base, 1 if LOW_CONFIDENCE_PATH.search(rel) else 0)


def route_span(route: Route) -> tuple[int, int]:
    """(registration line, handler line) when the handler is 0–15 lines below, else the
    registration line twice."""
    handler = route.handler_line
    if handler is not None and 0 <= handler - route.line <= HANDLER_SPAN_MAX:
        return route.line, handler
    return route.line, route.line


def route_ref(route: Route) -> dict:
    """``{method, path, file, line}`` for evidence and ``details`` lists."""
    method = route_label(route.methods, "")[:-1]  # the label without its trailing " "
    return {"method": method, "path": route.path, "file": route.file, "line": route.line}


def route_finding(
    rule_id: str,
    route: Route,
    *,
    severity: str,
    confidence: str,
    slots: Mapping[str, str] | None = None,
    variant: str | None = None,
    details: dict | None = None,
) -> RawFinding:
    """A finding on one route: slots ``route`` and ``fw`` filled (caller slots win), the
    route's id, and the span from ``route_span``."""
    line_start, line_end = route_span(route)
    filled = {
        "route": route_label(route.methods, route.path),
        "fw": FRAMEWORK_LABELS.get(route.framework, route.framework),
    }
    filled.update(slots or {})
    return RawFinding(
        rule_id=rule_id,
        severity=severity,
        confidence=confidence,
        file=route.file,
        line_start=line_start,
        line_end=line_end,
        slots=filled,
        variant=variant,
        fw=route.framework,
        route_ids=[route.id],
        details=dict(details or {}),
    )
