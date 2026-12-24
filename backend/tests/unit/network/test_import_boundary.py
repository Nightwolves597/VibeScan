"""Egress discipline by construction (R72): only `transport.py` opens sockets or resolves names,
no HTTP client library is imported, and `app.network.transport` stays inside the module."""

import ast
from pathlib import Path

APP = Path(__file__).resolve().parents[3] / "app"
NETWORK = APP / "network"
SOCKET_CALLS = {
    ("asyncio", "open_connection"),
    ("socket", "create_connection"),
    ("socket", "socket"),
    ("socket", "getaddrinfo"),
}
ANY_GETADDRINFO = "getaddrinfo"  # loop.getaddrinfo too
HTTP_CLIENTS = ("httpx", "urllib.request", "requests")
TRANSPORT = "app.network.transport"


def parse(path: Path) -> ast.Module:
    return ast.parse(path.read_text(encoding="utf-8"), filename=str(path))


def socket_references(tree: ast.Module) -> list[str]:
    found = []
    for node in ast.walk(tree):
        if isinstance(node, ast.Attribute):
            owner = node.value.id if isinstance(node.value, ast.Name) else None
            if (owner, node.attr) in SOCKET_CALLS or node.attr == ANY_GETADDRINFO:
                found.append(f"{owner}.{node.attr}")
        elif isinstance(node, ast.ImportFrom) and node.module in ("asyncio", "socket"):
            for alias in node.names:
                if (node.module, alias.name) in SOCKET_CALLS or alias.name == ANY_GETADDRINFO:
                    found.append(f"from {node.module} import {alias.name}")
    return found


def imported_modules(tree: ast.Module) -> set[str]:
    """Every module an import names, `from a import b` counting as both `a` and `a.b`."""
    names: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            names.update(alias.name for alias in node.names)
        elif isinstance(node, ast.ImportFrom) and node.module and node.level == 0:
            names.add(node.module)
            names.update(f"{node.module}.{alias.name}" for alias in node.names)
    return names


def network_modules() -> list[Path]:
    paths = sorted(NETWORK.glob("*.py"))
    assert NETWORK / "transport.py" in paths and len(paths) > 10
    return paths


def test_only_transport_opens_sockets_or_resolves_names():
    offenders = {
        path.name: refs
        for path in network_modules()
        if path.name != "transport.py" and (refs := socket_references(parse(path)))
    }
    assert offenders == {}
    assert socket_references(parse(NETWORK / "transport.py"))  # the check sees what it guards


def test_no_http_client_library_is_imported():
    offenders = {}
    for path in network_modules():
        bad = sorted(
            name
            for name in imported_modules(parse(path))
            if any(name == lib or name.startswith(f"{lib}.") for lib in HTTP_CLIENTS)
        )
        if bad:
            offenders[path.name] = bad
    assert offenders == {}


def test_transport_is_imported_only_by_the_network_module_and_its_api():
    api = APP / "api" / "network.py"
    offenders = [
        str(path.relative_to(APP))
        for path in sorted(APP.rglob("*.py"))
        if NETWORK not in path.parents
        and path != api
        and TRANSPORT in imported_modules(parse(path))
    ]
    assert offenders == []


def test_the_checks_catch_what_they_look_for():
    tree = ast.parse(
        "import asyncio, socket\n"
        "from socket import getaddrinfo\n"
        "import urllib.request\n"
        "from app.network import transport\n"
        "asyncio.open_connection\nsocket.socket\nloop.getaddrinfo\n"
    )
    assert sorted(socket_references(tree)) == [
        "asyncio.open_connection",
        "from socket import getaddrinfo",
        "loop.getaddrinfo",
        "socket.socket",
    ]
    assert {"urllib.request", TRANSPORT} <= imported_modules(tree)
