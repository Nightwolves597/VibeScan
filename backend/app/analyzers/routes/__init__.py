"""Per-framework route adapters (spec §5.3) and the one way they build ``Route`` records."""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass
from typing import TYPE_CHECKING

from app.analyzers.classify import classes_for, is_mutating, is_test_code
from app.analyzers.model import App, Route, Site, State
from app.analyzers.paths import normalize_path

if TYPE_CHECKING:
    from app.analyzers.corpus import Corpus
    from app.analyzers.detect import AppRoot
    from app.analyzers.guards import Edge


@dataclass
class AdapterResult:
    app: App
    routes: list[Route]
    sites: list[Site]


Adapter = Callable[["AppRoot", "Corpus", "Edge"], AdapterResult]


def make_route(
    app: App,
    *,
    kind: str = "route",
    methods: list[str],
    path: str,
    path_status: str,
    handler: str | None,
    file: str,
    line: int,
    handler_line: int | None,
    auth: State,
    rate_limit: State,
    csrf: State,
    body: list[str],
    body_limit: str | None = None,
    write_marker: bool = False,
    login_handler: bool = False,
    markers: set[str] | None = None,
    via_import: bool = False,
) -> Route:
    """A ``Route`` of ``app`` with its normalised path, classes, mutating and test-code flags
    and confidence: ``low`` for an unresolved path or test code, ``medium`` for a route found
    through an import, else ``high``. Ids are assigned later (``model.assign_route_ids``)."""
    norm = normalize_path(path, framework=app.framework)
    test_code = is_test_code(file)
    if path_status != "resolved" or test_code:
        confidence = "low"
    elif via_import:
        confidence = "medium"
    else:
        confidence = "high"
    return Route(
        app_id=app.id,
        framework=app.framework,
        kind=kind,
        methods=list(methods),
        path=norm,
        path_status=path_status,
        handler=handler,
        file=file,
        line=line,
        handler_line=handler_line,
        auth=auth,
        rate_limit=rate_limit,
        csrf=csrf,
        body=list(body),
        body_limit=body_limit,
        mutating=is_mutating(methods, body, write_marker),
        classes=classes_for(norm, methods),
        login_handler=login_handler,
        test_code=test_code,
        confidence=confidence,
        markers=set(markers or ()),
    )
