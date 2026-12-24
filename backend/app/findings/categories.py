"""The 12 vulnerability categories (spec §9) plus two internal buckets, with display metadata.

The findings part appends CWE_TO_CATEGORY, BANDIT_TEST_TO_CATEGORY and category_for_bandit() here.
"""

import re
from enum import StrEnum


class Category(StrEnum):
    injection = "injection"
    xss_csrf_ssrf = "xss_csrf_ssrf"
    payload_svg = "payload_svg"
    jwt = "jwt"
    session = "session"
    rate_limit = "rate_limit"
    dos = "dos"
    exposure = "exposure"
    protocols = "protocols"
    mfa = "mfa"
    api_auth = "api_auth"
    email_auth = "email_auth"
    meta = "meta"
    uncategorised = "uncategorised"


def _meta(label: str, owasp: str, description: str, order: int) -> dict:
    return {"label": label, "owasp": owasp, "description": description, "order": order}


CATEGORY_META: dict[Category, dict] = {
    Category.injection: _meta(
        "Injection / SQL injection",
        "A03:2021",
        "SQL, NoSQL, command and template injection from request data reaching a query or shell.",
        1,
    ),
    Category.xss_csrf_ssrf: _meta(
        "XSS / CSRF / SSRF",
        "A03:2021",
        "Unescaped HTML output, state-changing routes without CSRF protection, and server-side "
        "requests to user-controlled URLs.",
        2,
    ),
    Category.payload_svg: _meta(
        "Payload handling / SVG",
        "A08:2021",
        "Unsafe deserialisation, XML external entities, archive extraction, path traversal, mass "
        "assignment and unsanitised SVG uploads.",
        3,
    ),
    Category.jwt: _meta(
        "JWT secrets & verification",
        "A02:2021",
        "Hard-coded or weak JWT secrets, disabled signature verification, 'none' algorithm and "
        "tokens that never expire.",
        4,
    ),
    Category.session: _meta(
        "Session management",
        "A07:2021",
        "Cookies without Secure/HttpOnly/SameSite, predictable session ids, long lifetimes and "
        "missing session regeneration at login.",
        5,
    ),
    Category.rate_limit: _meta(
        "Rate limiting",
        "A07:2021",
        "Login, OTP, password-reset and token routes that accept unlimited attempts.",
        6,
    ),
    Category.dos: _meta(
        "DoS exposure",
        "A04:2021",
        "Requests without timeouts, unbounded uploads and queries, catastrophic regexes and "
        "missing body-size limits.",
        7,
    ),
    Category.exposure: _meta(
        "Exposure: ports, services, consoles",
        "A05:2021",
        "Debug mode, binding to all interfaces, published database ports, default credentials and "
        "secrets shipped to the browser.",
        8,
    ),
    Category.protocols: _meta(
        "Insecure protocols",
        "A02:2021",
        "Plain HTTP/FTP/Telnet, disabled certificate validation, weak TLS versions and weak or "
        "unsalted hashing.",
        9,
    ),
    Category.mfa: _meta(
        "MFA",
        "A07:2021",
        "Password logins without a second factor, weak OTP generation or comparison, and MFA "
        "bypass flags.",
        10,
    ),
    Category.api_auth: _meta(
        "API misplacement / missing auth",
        "A01:2021",
        "Mutating or sensitive routes without authentication, insecure direct object references "
        "and leftover debug or seed endpoints.",
        11,
    ),
    Category.email_auth: _meta(
        "Spear-phishing exposure (SPF/DKIM/DMARC)",
        "A05:2021",
        "Sending domains whose SPF, DKIM or DMARC records let anyone forge mail from them.",
        12,
    ),
    Category.meta: _meta(
        "Scan notes",
        "",
        "Informational notes about the scan itself (coverage gaps, scanner errors).",
        98,
    ),
    Category.uncategorised: _meta(
        "Uncategorised",
        "",
        "Findings whose rule or CWE did not map to one of the twelve categories.",
        99,
    ),
}

REAL_CATEGORIES: tuple[Category, ...] = tuple(
    sorted(
        (c for c in Category if c not in (Category.meta, Category.uncategorised)),
        key=lambda c: CATEGORY_META[c]["order"],
    )
)

# Categories that Bandit tests cover (the contract's coverage dict marks exactly these "ran").
BANDIT_CATEGORIES: frozenset[Category] = frozenset(
    {
        Category.injection,
        Category.xss_csrf_ssrf,
        Category.payload_svg,
        Category.jwt,
        Category.session,
        Category.dos,
        Category.exposure,
        Category.protocols,
    }
)

# Spec §9: "No upstream rules" — no vendored Semgrep pack covers these. email_auth is a DNS
# check (SPF/DKIM/DMARC), not source code, so no source scanner has anything to say about it.
NO_SEMGREP_RULES: frozenset[Category] = frozenset(
    {Category.rate_limit, Category.mfa, Category.email_auth}
)


# Categories the route analyzer (M3) checks; it ships in-tree, so it is always available.
ANALYZER_CATEGORIES: frozenset[Category] = frozenset(
    {Category.rate_limit, Category.mfa, Category.api_auth, Category.session, Category.exposure}
)
# The analyzer categories whose checks depend on the route inventory (spec §7.5).
ROUTE_CATEGORIES: frozenset[Category] = frozenset(
    {Category.rate_limit, Category.mfa, Category.api_auth}
)


def detectors_for(
    category: Category, *, bandit: bool, semgrep: bool, analyzer: bool = True
) -> list[str]:
    """Static detectors that can run for `category` on this machine, given tool availability."""
    detectors: list[str] = []
    if semgrep and category not in NO_SEMGREP_RULES:
        detectors.append("semgrep")
    if bandit and category in BANDIT_CATEGORIES:
        detectors.append("bandit")
    if analyzer and category in ANALYZER_CATEGORIES:
        detectors.append("analyzer")
    return detectors


# --- Bandit / CWE mapping (spec §14 step 3 and contract) ---------------------------------------

_CWE_TABLE: dict[Category, tuple[int, ...]] = {
    Category.injection: (
        77,
        78,
        89,
        90,
        91,
        94,
        95,
        917,
        943,
        1336,
        20,
        74,
        93,
        96,
        113,
        117,
        134,
        470,
    ),
    Category.xss_csrf_ssrf: (79, 116, 352, 601, 918, 346, 1021, 1385),
    Category.payload_svg: (22, 434, 502, 611, 776, 915, 1321, 73, 706, 829, 913),
    Category.jwt: (321, 347),
    Category.session: (330, 338, 384, 613, 614, 1004, 521),
    Category.rate_limit: (307, 799),
    Category.dos: (400, 409, 770, 1333, 362, 667),
    Category.exposure: (
        16,
        200,
        209,
        215,
        259,
        489,
        532,
        548,
        732,
        798,
        942,
        1327,
        219,
        250,
        269,
        276,
        522,
        538,
        668,
        778,
        1104,
    ),
    Category.protocols: (
        295,
        311,
        312,
        319,
        326,
        327,
        328,
        757,
        916,
        320,
        322,
        323,
        325,
        329,
        780,
        1204,
    ),
    Category.mfa: (308,),
    Category.api_auth: (284, 285, 287, 306, 639, 862, 863, 345, 841, 1220),
}
CWE_TO_CATEGORY: dict[int, Category] = {
    cwe: cat for cat, cwes in _CWE_TABLE.items() for cwe in cwes
}

_BANDIT_TABLE: dict[Category, tuple[str, ...]] = {
    Category.injection: (
        "B608",
        "B602",
        "B603",
        "B604",
        "B605",
        "B606",
        "B607",
        "B307",
        "B102",
        "B609",
        "B610",
        "B611",
    ),
    Category.payload_svg: (
        "B301",
        "B302",
        "B403",
        "B506",
        "B202",
        "B313",
        "B314",
        "B315",
        "B316",
        "B317",
        "B318",
        "B319",
        "B320",
        "B405",
        "B406",
        "B407",
        "B408",
        "B409",
        "B410",
        "B411",
    ),
    Category.xss_csrf_ssrf: ("B701", "B702", "B703", "B704"),  # jinja2 / mako / django / markupsafe
    Category.session: ("B311",),
    Category.dos: ("B113",),
    Category.exposure: ("B201", "B104", "B108", "B105", "B106", "B107"),
    Category.protocols: (
        "B501",
        "B502",
        "B503",
        "B504",
        "B505",
        "B507",
        "B323",
        "B310",
        "B312",
        "B321",
        "B401",
        "B402",
        "B303",
        "B324",
        "B304",
        "B305",
    ),
}
BANDIT_TEST_TO_CATEGORY: dict[str, Category] = {
    test_id: cat for cat, ids in _BANDIT_TABLE.items() for test_id in ids
}

JWT_CONTEXT = re.compile(r"(?i)jwt|secret|token")
B311_CONTEXT = re.compile(r"(?i)token|otp|session|secret|nonce|code")
_HARDCODED_PASSWORD_TESTS = frozenset({"B105", "B106", "B107"})


def b311_context_matches(code_line: str) -> bool:
    return B311_CONTEXT.search(code_line) is not None


def category_for_bandit(test_id: str, cwe_id: int | None, code_line: str) -> Category:
    """Contract rules: B105-B107 are jwt when the line mentions jwt/secret/token, else exposure;
    B311 is always session (the normaliser lowers its severity to info outside token contexts);
    other known test ids use the static table; unknown ids fall back to the CWE table."""
    if test_id in _HARDCODED_PASSWORD_TESTS:
        return Category.jwt if JWT_CONTEXT.search(code_line) else Category.exposure
    if test_id in BANDIT_TEST_TO_CATEGORY:
        return BANDIT_TEST_TO_CATEGORY[test_id]
    if cwe_id is not None and cwe_id in CWE_TO_CATEGORY:
        return CWE_TO_CATEGORY[cwe_id]
    return Category.uncategorised
