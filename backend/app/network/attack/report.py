"""Turns findings into a prompt for the user's own AI coding tool, and compares two attacks."""

from __future__ import annotations

from typing import Any


def fix_prompt(doc: dict[str, Any]) -> str | None:
    """One message to paste into Claude, Cursor or similar; None when there is nothing to fix."""
    findings = [f for f in doc.get("findings", []) if f["severity"] != "info"]
    if not findings:
        return None
    lines = [
        "I ran a security test against my own app and it found the problems below.",
        "Please fix them in my code, most serious first. For each one: find the code that causes "
        "it, make the smallest change that really fixes it, and keep everything else working. "
        "If one is not a real problem in this app, say why instead of changing code. When you are "
        "done, list what you changed and anything I have to do myself, such as replacing leaked "
        "keys.",
    ]
    for number, f in enumerate(findings, 1):
        places = [f["url"], *f.get("also", [])]
        lines.append(
            f"\n{number}. [{f['severity'].upper()}] {f['title']}\n"
            f"Where: {', '.join(places[:6])}\n"
            f"Seen: {f['evidence'][:300]}\n"
            f"Why it matters: {f['detail']}\n"
            f"Suggested fix: {f['fix']}"
        )
    return "\n".join(lines)


def compare(doc: dict[str, Any], previous: dict[str, Any]) -> dict[str, Any]:
    now = {(f["check"], f["title"]): f["title"] for f in doc["findings"]}
    before = {(f["check"], f["title"]): f["title"] for f in previous["findings"]}
    return {
        "previous_at": previous.get("started_at"),
        "previous_grade": previous.get("grade"),
        "fixed": [title for key, title in before.items() if key not in now],
        "new": [title for key, title in now.items() if key not in before],
        "still": sum(key in before for key in now),
    }
