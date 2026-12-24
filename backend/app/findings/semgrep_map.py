"""Maps a Semgrep rule to a VibeScan category (spec 6.2) and decides which rules to drop (6.1).

Mapping steps, first match wins: override file, rule metadata `vibescan.category`, rule-id
prefix, CWE table, keywords on the last id segment, else `uncategorised`.
"""

import re
from dataclasses import dataclass
from pathlib import Path

import yaml

from app.findings.categories import CWE_TO_CATEGORY, Category

OVERRIDES_FILE = "semgrep_overrides.yaml"  # under Settings.rules_dir
POSITIVE_MARKER_PREFIX = "ajinabraham.njsscan.good."
MAPPED_BY = ("override", "vibescan", "prefix", "cwe", "keyword", "none")

# Spec 6.2 step 4, in order, as regex alternations searched in the last id segment.
KEYWORDS: tuple[tuple[Category, str], ...] = (
    (
        Category.injection,
        r"sqli|sql|inject|command|exec|eval|shell|ldap|xpath|template|ssti|nosql|spawn|subprocess",
    ),
    (Category.xss_csrf_ssrf, r"xss|csrf|ssrf|redirect|innerhtml|html|escape|postmessage"),
    (
        Category.payload_svg,
        r"deserial|pickle|marshal|yaml|xxe|xml|traversal|prototype|upload|zip|tar|mass-assign",
    ),
    (Category.dos, r"redos|regex|dos|timeout|exhaust"),
    (Category.protocols, r"ssl|tls|cert|md5|sha1|crypto|cipher|hash|des|rc4|ecb|random|http"),
    (
        Category.exposure,
        r"secret|password|key|token|hardcoded|credential|permission|chmod|tmp|log",
    ),
    (Category.api_auth, r"auth|access"),
)
_KEYWORD_RES = tuple((cat, re.compile(pattern)) for cat, pattern in KEYWORDS)

_JWT_SEGMENTS = frozenset(
    {"jwt", "jsonwebtoken", "jose", "jwt-simple", "passport-jwt", "jwt-go", "jjwt", "java-jwt"}
)
_EXPOSURE_WORDS = ("cors", "debug", "bind", "actuator")
_CWE_RE = re.compile(r"CWE-(\d+)", re.IGNORECASE)


@dataclass(frozen=True)
class Overrides:
    exact: dict[str, Category]
    prefixes: dict[str, Category]


EMPTY_OVERRIDES = Overrides({}, {})

_cache: dict[tuple[Path, int], Overrides] = {}


def _category(name: object, key: object) -> Category:
    try:
        return Category(name)
    except ValueError:
        raise ValueError(f"semgrep_overrides.yaml: unknown category {name!r} for {key!r}") from None


def _table(raw: object, section: str) -> dict[str, Category]:
    if raw is None:
        return {}
    if not isinstance(raw, dict):
        raise ValueError(f"semgrep_overrides.yaml: {section!r} must be a mapping")
    return {str(key): _category(value, key) for key, value in raw.items()}


def load_overrides(path: Path) -> Overrides:
    """Read the override file; cached by (path, mtime). A missing file means no overrides."""
    try:
        mtime = path.stat().st_mtime_ns
    except OSError:
        return EMPTY_OVERRIDES
    cached = _cache.get((path, mtime))
    if cached is not None:
        return cached
    data = yaml.safe_load(path.read_text(encoding="utf-8"))
    if data is None:
        data = {}
    if not isinstance(data, dict):
        raise ValueError("semgrep_overrides.yaml: top level must be a mapping")
    extra = set(data) - {"overrides", "prefixes"}
    if extra:
        raise ValueError(f"semgrep_overrides.yaml: unknown key {sorted(extra)[0]!r}")
    result = Overrides(
        _table(data.get("overrides"), "overrides"), _table(data.get("prefixes"), "prefixes")
    )
    for stale in [k for k in _cache if k[0] == path]:
        del _cache[stale]
    _cache[(path, mtime)] = result
    return result


def parse_cwes(raw: object) -> list[int]:
    """CWE numbers from `metadata.cwe`, a list or a string, case-insensitive (`cwe-502`)."""
    if isinstance(raw, str):
        items: list[object] = [raw]
    elif isinstance(raw, list):
        items = list(raw)
    else:
        return []
    found: list[int] = []
    for item in items:
        if isinstance(item, str):
            found.extend(int(m) for m in _CWE_RE.findall(item))
    return found


def drop_reason(rule_id: str, metadata: dict) -> str | None:
    category = metadata.get("category")
    if category is not None and category != "security":
        return "non_security"
    if rule_id.startswith(POSITIVE_MARKER_PREFIX):
        return "positive_marker"
    return None


def _override_for(rule_id: str, overrides: Overrides) -> Category | None:
    if rule_id in overrides.exact:
        return overrides.exact[rule_id]
    matching = [p for p in overrides.prefixes if rule_id.startswith(p)]
    if matching:
        return overrides.prefixes[max(matching, key=len)]
    return None


def _prefix_category(rule_id: str) -> Category | None:
    segments = rule_id.lower().split(".")
    if any(seg in _JWT_SEGMENTS or "jwt" in seg for seg in segments):
        return Category.jwt
    if "insecure-transport" in segments:
        return Category.protocols
    if rule_id.lower().startswith("generic.secrets."):
        return Category.exposure
    if any("cookie" in seg or "session" in seg for seg in segments):
        return Category.session
    if (
        any(word in seg for seg in segments for word in _EXPOSURE_WORDS)
        or segments[0] == "dockerfile"
        or "docker-compose" in segments
    ):
        return Category.exposure
    return None


def category_for_semgrep(
    rule_id: str, metadata: dict, overrides: Overrides = EMPTY_OVERRIDES
) -> tuple[Category, str]:
    """The category and the step that decided it (one of MAPPED_BY)."""
    override = _override_for(rule_id, overrides)
    if override is not None:
        return override, "override"
    vibescan = metadata.get("vibescan")
    if isinstance(vibescan, dict):
        try:
            return Category(vibescan.get("category")), "vibescan"
        except ValueError:
            pass
    prefix = _prefix_category(rule_id)
    if prefix is not None:
        return prefix, "prefix"
    for cwe in parse_cwes(metadata.get("cwe")):
        if cwe in CWE_TO_CATEGORY:
            return CWE_TO_CATEGORY[cwe], "cwe"
    last = rule_id.lower().rsplit(".", 1)[-1]
    for category, pattern in _KEYWORD_RES:
        if pattern.search(last):
            return category, "keyword"
    return Category.uncategorised, "none"
