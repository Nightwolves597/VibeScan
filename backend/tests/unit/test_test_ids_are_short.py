"""Every test id stays short.

Pytest exports the current test id as PYTEST_CURRENT_TEST, and Windows refuses an
environment variable over 32,767 characters: the test then errors at setup and
teardown, and the multi-megabyte error report stalls the CI log (M3 lane, CI run
42096451186). Parametrized tests with large inputs must pass ``ids=``.
"""

from __future__ import annotations

import subprocess
import sys
from pathlib import Path

LIMIT = 1_000


def test_no_test_id_is_longer_than_the_limit():
    backend = Path(__file__).resolve().parents[2]
    out = subprocess.run(
        [sys.executable, "-m", "pytest", "--collect-only", "-q", "-p", "no:cacheprovider"],
        cwd=backend,
        capture_output=True,
        text=True,
        timeout=600,
        check=False,
    )
    assert out.returncode == 0, out.stdout[-2000:] + out.stderr[-2000:]
    long_ids = [line for line in out.stdout.splitlines() if "::" in line and len(line) > LIMIT]
    assert not long_ids, [line[:120] + f"... ({len(line)} chars)" for line in long_ids]
