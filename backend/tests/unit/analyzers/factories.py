"""Record factories shared by the analyzer unit tests (written once; later tasks import them)."""

from __future__ import annotations

from app.analyzers.model import App, Evidence, Route, Site, State


def ev(
    marker: str = "login_required",
    scope: str = "route",
    strength: str = "explicit",
    file: str | None = "app.py",
    line: int | None = 1,
) -> Evidence:
    return Evidence(marker=marker, scope=scope, strength=strength, file=file, line=line)


def route(**overrides) -> Route:
    fields: dict = {
        "app_id": "ap_00000000",
        "framework": "flask",
        "kind": "route",
        "methods": ["POST"],
        "path": "/login",
        "path_status": "resolved",
        "handler": "login",
        "file": "app.py",
        "line": 10,
        "handler_line": 11,
        "auth": State("none"),
        "rate_limit": State("none"),
        "csrf": State("unknown"),
        "body": [],
        "body_limit": None,
        "mutating": True,
        "classes": ["login"],
        "login_handler": False,
        "test_code": False,
        "confidence": "high",
    }
    fields.update(overrides)
    return Route(**fields)


def app(**overrides) -> App:
    fields: dict = {
        "id": "ap_00000000",
        "framework": "flask",
        "root": ".",
        "entry_file": "app.py",
        "entry_line": 3,
    }
    fields.update(overrides)
    return App(**fields)


def site(
    kind: str,
    *,
    file: str = "app.py",
    line: int = 5,
    app_id: str | None = "ap_00000000",
    framework: str | None = "flask",
    **data,
) -> Site:
    return Site(kind=kind, file=file, line=line, app_id=app_id, framework=framework, data=data)
