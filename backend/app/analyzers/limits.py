"""Every cap the analyzer honours (spec §5.6). Module constants so tests can monkeypatch them."""

from __future__ import annotations

ANALYZER_TIMEOUT_S = 180
ANALYZER_SOFT_DEADLINE_S = 120
ANALYZER_MAX_FILES = 6000
ANALYZER_FILE_MAX_BYTES = 512 * 1024
ANALYZER_TOTAL_MAX_BYTES = 64 * 1024 * 1024
MINIFIED_MIN_BYTES = 20 * 1024
MINIFIED_AVG_LINE = 400
JS_MAX_TOKENS = 400_000
PY_MAX_NODES = 2_000_000
REGEX_TIMEOUT_S = 0.25
MATCHER_TIMEOUT_S = 0.05
IMPORT_HOPS = 4
INCLUDE_DEPTH = 8
MAX_ROUTES = 5000
MAX_APPS = 200
MAX_ANALYZER_FINDINGS = 1000
MAX_FINDINGS_PER_RULE = 100
MAX_ANALYZER_JSON_BYTES = 16 * 1024 * 1024
CONFIG_JSON_MAX_BYTES = 1024 * 1024
CONFIG_MAX_DEPTH = 6
UNSUPPORTED_SCAN_BYTES = 64 * 1024
NO_AUTH_LAYER_MIN = 3
RECURSION_LIMIT = 6000
THREAD_STACK_BYTES = 64 * 1024 * 1024

CANDIDATE_SUFFIXES = (
    ".py",
    ".js",
    ".jsx",
    ".mjs",
    ".cjs",
    ".ts",
    ".tsx",
    ".json",
    ".yaml",
    ".yml",
    ".toml",
    ".conf",
    ".tf",
)
_CANDIDATE_NAME_PREFIXES = (".env", "Caddyfile", "svelte.config.", "nuxt.config.")


def is_candidate(rel: str) -> bool:
    """True when the analyzer reads this upload-relative path (by suffix or by name)."""
    base = rel.replace("\\", "/").rsplit("/", 1)[-1]
    if not base:
        return False
    return base.lower().endswith(CANDIDATE_SUFFIXES) or base.startswith(_CANDIDATE_NAME_PREFIXES)
