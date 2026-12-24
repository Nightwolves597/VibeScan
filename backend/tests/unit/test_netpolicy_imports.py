"""R73: only the network and email code may open egress (sessions, kill switch, logging)."""

import ast
from pathlib import Path

BACKEND = Path(__file__).resolve().parents[2]
ALLOWED = (
    "app/network/",
    "app/email/",
    "app/api/network.py",
    "app/api/email.py",
    "app/api/system.py",
    "app/netpolicy.py",
)
PURE = {
    "check_target",
    "Decision",
    "REFUSAL_CODES",
    "REFUSAL_COPY",
    "scope_of",
    "network_switch",
    "dns_live_allowed",
    "NetworkCaps",
    "NETWORK_CAPS",
    "EmailCaps",
    "EMAIL_CAPS",
    "Scope",
    "NetKind",
}


def test_only_the_network_and_email_code_may_open_egress():
    bad = []
    for path in sorted((BACKEND / "app").rglob("*.py")):
        rel = path.relative_to(BACKEND).as_posix()
        if rel.startswith(ALLOWED):
            continue
        for node in ast.walk(ast.parse(path.read_text("utf-8"))):
            if isinstance(node, ast.ImportFrom) and node.module == "app.netpolicy":
                bad += [f"{rel}: {a.name}" for a in node.names if a.name not in PURE]
            elif (
                isinstance(node, ast.ImportFrom)
                and node.module == "app"
                and any(a.name == "netpolicy" for a in node.names)
            ):
                bad.append(f"{rel}: import of the whole module")
            elif isinstance(node, ast.Import) and any(
                a.name == "app.netpolicy" for a in node.names
            ):
                bad.append(f"{rel}: import of the whole module")
    assert bad == []
