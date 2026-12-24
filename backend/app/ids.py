"""Identifiers: time-ordered 26-hex ids for rows, 8-hex ids for workspace folders."""

import secrets
import time


def new_id() -> str:
    """26 lowercase hex chars: 12 hex of unix milliseconds (sorts by time) + 14 random hex."""
    return f"{int(time.time() * 1000):012x}{secrets.token_hex(7)}"


def short_id() -> str:
    """8 lowercase hex chars for workspace directory names (keeps Windows paths short)."""
    return secrets.token_hex(4)
