"""Route classes, the mutating rule and the login-handler markers (spec §5.4).

Classes are computed on the normalised, lower-cased path. A segment token is a path segment
split on ``-``, ``_`` and ``.``; matching is anchored to segments and tokens, so ``/catalog``
never matches ``log``. Pure string work: nothing here reads upload content beyond the path.
"""

from __future__ import annotations

import re
from collections.abc import Sequence

from app.analyzers.model import CLASSES
from app.analyzers.paths import UNKNOWN_PREFIX
from app.analyzers.textutil import LOW_CONFIDENCE_PATH

# rate_limit precedence order is otp > login > reset > signup > payment
RATE_CLASSES = ("login", "reset", "otp", "signup", "payment")
API_AUTH_EXEMPT = ("public", "login", "reset", "otp", "signup", "webhook")
SENSITIVE_CLASSES = ("login", "reset", "otp", "signup", "payment", "admin", "debug", "data")
PASSWORD_FIELDS = frozenset({"password", "passwd", "pass"})
LOGIN_CALLS = (
    "check_password",
    "checkpw",
    "bcrypt.compare",
    "verify_password",
    "authenticate",
    "pwd_context.verify",
    "argon2.verify",
    "login_user",
    "signInWithPassword",
)
WRITE_CALLS = ("save", "delete", "create", "create_user", "update", "bulk_create")

# Spec §5.4 token tables, verbatim. Single words match any segment token; entries with a
# separator (``-``, ``_``, ``.`` or ``/``) match a whole segment or consecutive whole segments.
_TOKENS: dict[str, tuple[str, ...]] = {
    "login": (
        "login",
        "signin",
        "sign-in",
        "logon",
        "authenticate",
        "token",
        "jwt",
        "refresh",
        "oauth/token",
    ),
    "reset": (
        "forgot",
        "reset",
        "recover",
        "recovery",
        "password-reset",
        "reset-password",
        "change-password",
    ),
    "otp": (
        "otp",
        "2fa",
        "mfa",
        "totp",
        "two-factor",
        "twofactor",
        "passcode",
        "magic-link",
        "magiclink",
        "verify-code",
        "verify-otp",
        "confirm-code",
        "sms-code",
    ),
    "signup": ("signup", "sign-up", "register", "registration", "join", "create-account"),
    "payment": (
        "pay",
        "payment",
        "payments",
        "checkout",
        "charge",
        "card",
        "cards",
        "refund",
        "transfer",
        "withdraw",
        "payout",
        "redeem",
        "coupon",
        "promo",
        "giftcard",
        "gift-card",
        "topup",
    ),
    "admin": (
        "admin",
        "administrator",
        "superuser",
        "staff",
        "backoffice",
        "back-office",
        "internal",
        "ops",
        "manage",
        "management",
        "__admin",
        "_admin",
    ),
    "debug": (
        "debug",
        "_debug",
        "__debug__",
        "test",
        "testing",
        "seed",
        "seeds",
        "dev",
        "devtools",
        "diagnostics",
        "phpinfo",
        "actuator",
        "console",
        "shell",
        "eval",
        "exec",
        "graphiql",
        "playground",
    ),
    "data": (
        "user",
        "users",
        "me",
        "account",
        "accounts",
        "customer",
        "customers",
        "order",
        "orders",
        "export",
        "exports",
        "invoice",
        "invoices",
        "billing",
        "metrics",
        "config",
        "logs",
        "secrets",
        "keys",
        "tokens",
    ),
    "public": (
        "health",
        "healthz",
        "ready",
        "readyz",
        "live",
        "status",
        "ping",
        "public",
        "contact",
        "subscribe",
        "newsletter",
        "waitlist",
        "feedback",
        "logout",
        "signout",
        "csp-report",
        "track",
        "analytics",
        "beacon",
    ),
    "webhook": ("webhook", "webhooks", "hook", "hooks"),
}
_SESSION_TOKENS = frozenset({"session", "sessions"})  # login only for POST or "*"
_PAYMENT_EXCLUDERS = frozenset({"webhook", "webhooks", "hook", "callback", "notify", "ipn"})
# An export under an admin path is the admin class's concern; elsewhere it is data.
_ADMIN_SCOPED_DATA = frozenset({"export", "exports"})

_SPLIT = re.compile(r"[-_.]")
_ENTRY_SPLIT = re.compile(r"[-_./]")


def _parts(text: str, splitter: re.Pattern[str]) -> list[str]:
    return [p for p in splitter.split(text) if p]


_WORDS: dict[str, frozenset[str]] = {
    cls: frozenset(e for e in entries if not _ENTRY_SPLIT.search(e))
    for cls, entries in _TOKENS.items()
}
_MULTI: dict[str, tuple[tuple[str, ...], ...]] = {
    cls: tuple(tuple(_parts(e, _ENTRY_SPLIT)) for e in entries if _ENTRY_SPLIT.search(e))
    for cls, entries in _TOKENS.items()
}


def segment_tokens(path: str) -> list[list[str]]:
    """Per literal segment of the lower-cased path: ``[segment, *parts split on - _ .]``.

    Params (``:id``), catch-alls (``*rest``) and the unknown prefix ``…`` are skipped.
    """
    out: list[list[str]] = []
    for seg in path.lower().split("/"):
        if not seg or seg[0] in ":*" or seg.startswith(UNKNOWN_PREFIX):
            continue
        out.append([seg, *_parts(seg, _SPLIT)])
    return out


def _multi_matches(
    segs: list[list[str]], entries: tuple[tuple[str, ...], ...], consumed: set[int]
) -> bool:
    """True when consecutive whole segments spell one entry; marks those segments consumed."""
    hit = False
    for entry in entries:
        for start in range(len(segs)):
            run: list[str] = []
            end = start
            while end < len(segs) and len(run) < len(entry):
                run.extend(segs[end][1:])
                end += 1
            if tuple(run) == entry:
                consumed.update(range(start, end))
                hit = True
    return hit


def classes_for(path: str, methods: Sequence[str]) -> list[str]:
    """Route classes of ``path`` in ``CLASSES`` order (spec §5.4)."""
    segs = segment_tokens(path)
    consumed: set[int] = set()
    found = {cls for cls, entries in _MULTI.items() if _multi_matches(segs, entries, consumed)}
    free = {tok for i, seg in enumerate(segs) if i not in consumed for tok in seg[1:]}
    every = {tok for seg in segs for tok in seg[1:]}
    found.update(cls for cls, words in _WORDS.items() if words & free)
    if free & _SESSION_TOKENS and ("POST" in methods or "*" in methods):
        found.add("login")
    if every & _PAYMENT_EXCLUDERS:
        found.discard("payment")
    if "admin" in found and not free & (_WORDS["data"] - _ADMIN_SCOPED_DATA):
        found.discard("data")
    if found & set(SENSITIVE_CLASSES):
        found.discard("public")
    return [cls for cls in CLASSES if cls in found]


def is_mutating(methods: Sequence[str], body: Sequence[str], write_marker: bool) -> bool:
    """POST/PUT/PATCH/DELETE, or ``*`` with a body write marker or a request body read."""
    if any(m in methods for m in ("POST", "PUT", "PATCH", "DELETE")):
        return True
    if "*" not in methods:
        return False
    return write_marker or any(b in body for b in ("json", "form", "multipart", "raw"))


def is_login_call(dotted: str) -> bool:
    """The dotted call name ends, on a dot boundary, with one of ``LOGIN_CALLS``."""
    return any(dotted == c or dotted.endswith("." + c) for c in LOGIN_CALLS)


def is_test_code(rel: str) -> bool:
    """The route's file looks like test or example code (``LOW_CONFIDENCE_PATH``)."""
    return LOW_CONFIDENCE_PATH.search(rel) is not None
