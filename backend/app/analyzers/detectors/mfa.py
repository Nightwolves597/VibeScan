"""The mfa detector (spec §6.2): fixed bypass codes, timing-unsafe code checks, MFA switched off
in config or by a request/env flag, and password logins with no second factor.

Python is read from the ``ast`` trees and JS/TS from the token streams of the corpus, so comments
are never read. Identifiers and string literals of the upload are matched with timed ``regex``
patterns.
"""

from __future__ import annotations

import ast
from collections.abc import Iterator, Sequence
from dataclasses import dataclass
from typing import TYPE_CHECKING

import regex

from app.analyzers.configscan import truthy
from app.analyzers.detectors import (
    DetectorInput,
    file_confidence,
    route_confidence,
    route_finding,
    route_ref,
)
from app.analyzers.jstok import Token, match_close, split_call, string_value
from app.analyzers.limits import REGEX_TIMEOUT_S
from app.analyzers.model import App, ConfigFlag, RawFinding, Route
from app.analyzers.pyfacts import PyModule, final_name

if TYPE_CHECKING:
    from app.analyzers.corpus import Corpus

OTP_BYPASS_CONSTANT = "vibescan.mfa.otp_bypass_constant"
OTP_COMPARE_TIMING = "vibescan.mfa.otp_compare_timing"
DISABLED_BY_CONFIG = "vibescan.mfa.disabled_by_config"
BYPASS_FLAG = "vibescan.mfa.bypass_flag"
PASSWORD_LOGIN_WITHOUT_MFA = "vibescan.mfa.password_login_without_mfa"
RULE_IDS = (
    OTP_BYPASS_CONSTANT,
    OTP_COMPARE_TIMING,
    DISABLED_BY_CONFIG,
    BYPASS_FLAG,
    PASSWORD_LOGIN_WITHOUT_MFA,
)

MFA_LIBS = (
    "pyotp",
    "django_otp",
    "two_factor",
    "allauth.mfa",
    "speakeasy",
    "otplib",
    "@otplib/",
    "@simplewebauthn/",
    "webauthn",
    "fido2",
)  # flask_security only with SECURITY_TWO_FACTOR = True
IDP_LIBS = {
    "auth0": "Auth0",
    "@auth0/": "Auth0",
    "@clerk/": "Clerk",
    "aws-amplify": "Amazon Cognito",
    "amazon-cognito-": "Amazon Cognito",
    "firebase/auth": "Firebase",
    "firebase-admin": "Firebase",
    "@supabase/": "Supabase",
    "next-auth": "NextAuth",
    "@auth/": "Auth.js",
    "authlib": "Authlib",
    "social_django": "Python Social Auth",
    "allauth.socialaccount": "django-allauth",
}
FLASK_SECURITY = "flask_security"
FLASK_SECURITY_TWO_FACTOR = "SECURITY_TWO_FACTOR"
MFA_CONFIG_KEYS = frozenset(
    {
        "mfaRequired",
        "requireMfa",
        "mfa_required",
        "MFA_REQUIRED",
        "MFA_ENABLED",
        "enforce2fa",
        "twoFactorRequired",
        "two_factor_required",
        "otpEnabled",
    }
)
APP_LIST_MAX = 10
OTP_HELPERS_MAX = 20
BYPASS_WORDS = frozenset({"bypass", "master", "debug", "test", "letmein"})
TIMING_SAFE = frozenset({"compare_digest", "timingSafeEqual"})

OTP_WORD = regex.compile(r"(?i)otp|totp|mfa|2fa|two_?factor|passcode|verify_?code")
SKIP_FUNC = regex.compile(r"(?i)(^|_)test|^fake_|^mock_")
TIMING_WORD = regex.compile(r"(?i)otp|code|token|expected|supplied")
FLAG_WORD = regex.compile(r"(?i)skip_?mfa|bypass_?mfa|mfa_?bypass|disable_?mfa|no_?2fa")
# A login handler that references a second factor has one (spec §6.2 "MFA markers"). Matched
# on the words of an identifier (snake_case and camelCase parts), so ``footprint`` is not one.
SECOND_FACTOR_WORDS = frozenset({"otp", "totp", "hotp", "mfa", "2fa", "passcode", "twofactor"})
SECOND_FACTOR_PAIRS = frozenset({("two", "factor"), ("second", "factor"), ("verify", "code")})
IDENT_WORD = regex.compile(r"[A-Z]+(?![a-z])|[A-Z]?[a-z]+|\d+[A-Z]+(?![a-z])|\d+[a-z]*")
_NAME_MAX = 256

REQUEST_ROOTS = frozenset({"request", "req"})
JS_KEYWORDS = frozenset(
    {
        "if",
        "for",
        "while",
        "switch",
        "catch",
        "with",
        "return",
        "typeof",
        "await",
        "new",
        "else",
        "do",
        "case",
        "in",
        "of",
        "void",
        "delete",
        "throw",
        "yield",
        "instanceof",
        "function",
        "async",
    }
)
JS_NON_NAMES = frozenset({"true", "false", "null", "undefined", "this", "NaN", "Infinity"})
JS_FALSY_RETURNS = frozenset({"false", "null", "undefined", ";", "}"})
_JS_TYPE_SCAN_MAX = 40
_JS_STATEMENT_MAX = 200


def _match(rx: regex.Pattern, text: str) -> str | None:
    try:
        m = rx.search(text[:_NAME_MAX], timeout=REGEX_TIMEOUT_S)
    except TimeoutError:
        return None
    return None if m is None else m.group(0)


def _words(identifier: str) -> list[str]:
    """``verifyOTPCode`` -> ``["verify", "otp", "code"]``; ``is_2fa_on`` -> ``["is", "2fa",
    "on"]``."""
    try:
        found = IDENT_WORD.findall(identifier[:_NAME_MAX], timeout=REGEX_TIMEOUT_S)
    except TimeoutError:
        return []
    return [w.lower() for w in found]


def _names_second_factor(identifier: str) -> bool:
    words = _words(identifier)
    if any(w in SECOND_FACTOR_WORDS for w in words):
        return True
    return any(pair in SECOND_FACTOR_PAIRS for pair in zip(words, words[1:], strict=False))


def _is_bypass_literal(value: str) -> bool:
    if value.isascii() and value.isdigit() and 4 <= len(value) <= 8:
        return True
    return value.lower() in BYPASS_WORDS


def _otp_function(name: str | None, params: Sequence[str]) -> bool:
    """An OTP check by its name or a parameter name; ``*_test*``, ``fake_*`` and ``mock_*``
    functions are never one."""
    if name and _match(SKIP_FUNC, name) is not None:
        return False
    return any(_match(OTP_WORD, n) is not None for n in [name or "", *params] if n)


def _finding(
    rule_id: str,
    file: str,
    line: int,
    *,
    severity: str,
    confidence: str,
    slots: dict[str, str],
    fw: str | None,
    details: dict | None = None,
) -> RawFinding:
    return RawFinding(
        rule_id=rule_id,
        severity=severity,
        confidence=confidence,
        file=file,
        line_start=line,
        line_end=line,
        slots=slots,
        variant=None,
        fw=fw,
        route_ids=[],
        details=dict(details or {}),
    )


def _rel_under(rel: str, root: str) -> str | None:
    root = root.strip("/")
    if root in (".", ""):
        return rel
    return rel[len(root) + 1 :] if rel.startswith(root + "/") else None


def _app_of(rel: str, apps: Sequence[App]) -> App | None:
    """The app with the longest root that holds ``rel``."""
    best: App | None = None
    best_len = -1
    for a in apps:
        root = a.root.strip("/")
        depth = 0 if root in (".", "") else len(root)
        if _rel_under(rel, a.root) is not None and depth > best_len:
            best, best_len = a, depth
    return best


# --- library markers ------------------------------------------------------------------------


def _lib_match(name: str, key: str) -> bool:
    if key.endswith(("/", "-")):
        return name.startswith(key)
    return name == key or name.startswith(key + ".") or name.startswith(key + "/")


def _py_imports(module: PyModule) -> Iterator[str]:
    for node in ast.walk(module.tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                yield alias.name
        elif isinstance(node, ast.ImportFrom) and node.level == 0 and node.module:
            yield node.module
            for alias in node.names:
                if alias.name != "*":
                    yield f"{node.module}.{alias.name}"


def _js_imports(tokens: Sequence[Token]) -> Iterator[str]:
    """``import … from 'x'``, ``import 'x'``, ``export … from 'x'``, ``require('x')`` and
    ``import('x')``."""
    for i, tok in enumerate(tokens):
        spec = string_value(tok)
        if spec is None or i == 0:
            continue
        prev = tokens[i - 1]
        if prev.kind == "id" and prev.value in ("from", "import"):
            yield spec
        elif (
            prev.value == "("
            and i >= 2
            and tokens[i - 2].kind == "id"
            and tokens[i - 2].value in ("require", "import")
            and i + 1 < len(tokens)
            and tokens[i + 1].value == ")"
        ):
            yield spec


def _two_factor_on(module: PyModule) -> bool:
    """``SECURITY_TWO_FACTOR = True`` as a constant, a ``config[...]`` item or a keyword."""
    if module.consts.get(FLASK_SECURITY_TWO_FACTOR) is True:
        return True
    for node in ast.walk(module.tree):
        if isinstance(node, ast.Assign) and _is_true(node.value):
            for target in node.targets:
                if (
                    isinstance(target, ast.Subscript)
                    and isinstance(target.slice, ast.Constant)
                    and target.slice.value == FLASK_SECURITY_TWO_FACTOR
                ):
                    return True
        elif isinstance(node, ast.keyword):
            if node.arg == FLASK_SECURITY_TWO_FACTOR and _is_true(node.value):
                return True
    return False


def _is_true(node: ast.AST) -> bool:
    return isinstance(node, ast.Constant) and node.value is True


def app_markers(app: App, corpus: Corpus) -> tuple[list[str], list[str]]:
    """(MFA library markers, delegated IdP labels) imported anywhere under the app root,
    each distinct, in file order, at most ``APP_LIST_MAX``."""
    markers: list[str] = []
    idps: list[str] = []
    flask_security = two_factor = False
    for rel in corpus.under(app.root):
        names: list[str] = []
        module = corpus.py.get(rel)
        if module is not None:
            names = list(_py_imports(module))
            two_factor = two_factor or _two_factor_on(module)
        elif rel in corpus.js:
            names = list(_js_imports(corpus.js[rel].tokens))
        for name in names:
            for key in MFA_LIBS:
                if _lib_match(name, key) and key not in markers:
                    markers.append(key)
            for key, label in IDP_LIBS.items():
                if _lib_match(name, key) and label not in idps:
                    idps.append(label)
            flask_security = flask_security or _lib_match(name, FLASK_SECURITY)
    if flask_security and two_factor and FLASK_SECURITY not in markers:
        markers.append(FLASK_SECURITY)
    return markers[:APP_LIST_MAX], idps[:APP_LIST_MAX]


# --- Python functions -----------------------------------------------------------------------

_PyFunc = ast.FunctionDef | ast.AsyncFunctionDef
_SCOPES = (ast.FunctionDef, ast.AsyncFunctionDef, ast.Lambda, ast.ClassDef)


def _py_params(fn: _PyFunc) -> list[str]:
    a = fn.args
    names = [p.arg for p in (*a.posonlyargs, *a.args, *a.kwonlyargs)]
    names += [p.arg for p in (a.vararg, a.kwarg) if p is not None]
    return names


def _own_nodes(nodes: Sequence[ast.AST]) -> Iterator[ast.AST]:
    """Every node under ``nodes`` without entering nested functions, lambdas or classes."""
    stack = list(reversed(nodes))
    while stack:
        node = stack.pop()
        yield node
        stack.extend(
            reversed([c for c in ast.iter_child_nodes(node) if not isinstance(c, _SCOPES)])
        )


def _py_functions(module: PyModule) -> Iterator[_PyFunc]:
    for node in ast.walk(module.tree):
        if isinstance(node, _PyFunc):
            yield node


def _py_name(node: ast.AST) -> str | None:
    """A ``Name`` or the final component of an ``Attribute`` chain (calls excluded)."""
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        return node.attr
    return None


def _str_const(node: ast.AST) -> str | None:
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        return node.value
    return None


def _py_succeeds(body: Sequence[ast.stmt]) -> bool:
    """The branch returns something other than ``False`` / ``None``."""
    for node in _own_nodes(body):
        if isinstance(node, ast.Return) and node.value is not None:
            v = node.value
            if not (isinstance(v, ast.Constant) and v.value in (False, None)):
                return True
    return False


def _py_bypass(fn: _PyFunc) -> Iterator[tuple[int, str]]:
    """(comparison line, literal) for ``name ==/is "<code>"`` in an ``if`` whose branch
    succeeds."""
    for node in _own_nodes(fn.body):
        if not isinstance(node, ast.If):
            continue
        hits = list(_py_literal_compares(node.test))
        # The branch is walked only for a hit, so nested ifs never cost more than one pass.
        if hits and _py_succeeds(node.body):
            yield from hits


def _py_literal_compares(test: ast.expr) -> Iterator[tuple[int, str]]:
    for cmp in _own_nodes([test]):
        if not isinstance(cmp, ast.Compare) or len(cmp.ops) != 1:
            continue
        if not isinstance(cmp.ops[0], ast.Eq | ast.Is):
            continue
        left, right = cmp.left, cmp.comparators[0]
        for name_side, lit_side in ((left, right), (right, left)):
            literal = _str_const(lit_side)
            if _py_name(name_side) and literal is not None and _is_bypass_literal(literal):
                yield cmp.lineno, literal
                break


def _py_timing(fn: _PyFunc) -> Iterator[int]:
    for node in _own_nodes(fn.body):
        if not isinstance(node, ast.Compare) or len(node.ops) != 1:
            continue
        if not isinstance(node.ops[0], ast.Eq):
            continue
        names = [_py_name(node.left), _py_name(node.comparators[0])]
        if all(n and _match(TIMING_WORD, n) for n in names):
            yield node.lineno


def _reads_request(test: ast.AST) -> bool:
    for node in _own_nodes([test]):
        if isinstance(node, ast.Name) and node.id in REQUEST_ROOTS:
            return True
        if (
            isinstance(node, ast.Attribute)
            and node.attr in ("environ", "getenv")
            and isinstance(node.value, ast.Name)
            and node.value.id == "os"
        ):
            return True
    return False


def _py_flag_name(test: ast.AST) -> str | None:
    for node in _own_nodes([test]):
        text = _str_const(node) or _py_name(node)
        if text and _match(FLAG_WORD, text):
            return text
    return None


def _py_flags(module: PyModule) -> Iterator[tuple[int, str, str]]:
    """(line, enclosing function, flag) for an ``if`` test that reads a request value or an
    environment variable named like an MFA skip flag."""
    stack: list[tuple[ast.AST, str]] = [(module.tree, "")]
    while stack:
        node, func = stack.pop()
        if isinstance(node, _PyFunc):
            func = node.name
        if isinstance(node, ast.If) and _reads_request(node.test):
            flag = _py_flag_name(node.test)
            if flag is not None:
                yield node.test.lineno, func, flag
        stack.extend((c, func) for c in ast.iter_child_nodes(node))


def _py_calls(nodes: Sequence[ast.AST]) -> tuple[set[str], set[str]]:
    """(final names of calls, every identifier) under ``nodes``."""
    calls: set[str] = set()
    names: set[str] = set()
    for node in _own_nodes(nodes):
        if isinstance(node, ast.Call):
            name = final_name(node.func)
            if name:
                calls.add(name)
        name = _py_name(node)
        if name:
            names.add(name)
    return calls, names


# --- JS functions ---------------------------------------------------------------------------


@dataclass(frozen=True)
class JsFunc:
    name: str | None
    params: tuple[str, ...]
    body_start: int  # index of "{" (or the first token of an expression body)
    body_end: int  # index of the matching "}" (or one past the expression body)
    line: int


def _expr_end(tokens: Sequence[Token], start: int) -> int:
    """One past an arrow's expression body: the first top-level ``, ; ) ] }``."""
    j = start
    while j < len(tokens):
        tok = tokens[j]
        if tok.kind == "punct":
            if tok.value in (",", ";", ")", "]", "}"):
                return j
            close = match_close(tokens, j)
            if close > j:
                j = close
        j += 1
    return j


def _after_params(tokens: Sequence[Token], close: int) -> int:
    """Index of the ``{`` / ``=>`` after a parameter list, skipping a TS return type."""
    k = close + 1
    if k < len(tokens) and tokens[k].value == ":" and tokens[k].kind == "punct":
        end = min(len(tokens), k + _JS_TYPE_SCAN_MAX)
        j = k + 1
        while j < end:
            v = tokens[j].value if tokens[j].kind == "punct" else ""
            if v in ("{", "=>"):
                # `: { a: T } {` — an object type is followed by the body brace
                if v == "{" and j + 1 < len(tokens):
                    c = match_close(tokens, j)
                    if c > j and c + 1 < len(tokens) and tokens[c + 1].value in ("{", "=>"):
                        return c + 1
                return j
            if v in (";", ",", ")", "}", "="):
                return -1
            j += 1
        return -1
    return k


def _assigned_name(tokens: Sequence[Token], j: int) -> str | None:
    """``NAME =`` / ``NAME :`` ending at ``j`` (``async`` / ``function`` skipped)."""
    while j >= 0 and tokens[j].kind == "id" and tokens[j].value in ("async", "function"):
        j -= 1
    if j >= 1 and tokens[j].value in ("=", ":") and tokens[j - 1].kind == "id":
        return tokens[j - 1].value
    return None


def _js_params(tokens: Sequence[Token], open_: int) -> tuple[str, ...]:
    out: list[str] = []
    for s, e in split_call(tokens, open_):
        for j in range(s, e):
            if tokens[j].kind == "id":
                out.append(tokens[j].value)
                break
    return tuple(out)


def _body(tokens: Sequence[Token], k: int) -> tuple[int, int] | None:
    if tokens[k].value == "{":
        end = match_close(tokens, k)
        return (k, end) if end > k else None
    if tokens[k].value == "=>" and k + 1 < len(tokens):
        if tokens[k + 1].value == "{" and tokens[k + 1].kind == "punct":
            end = match_close(tokens, k + 1)
            return (k + 1, end) if end > k + 1 else None
        return k + 1, _expr_end(tokens, k + 1)
    return None


def _js_functions(tokens: Sequence[Token]) -> list[JsFunc]:
    """Function declarations and expressions, arrows and method shorthands."""
    out: list[JsFunc] = []
    n = len(tokens)
    for i, tok in enumerate(tokens):
        if tok.kind == "id" and i + 1 < n and tokens[i + 1].value == "=>":
            if tok.value in JS_KEYWORDS:
                continue
            span = _body(tokens, i + 1)
            if span:
                name = _assigned_name(tokens, i - 1)
                out.append(JsFunc(name, (tok.value,), *span, tok.line))
            continue
        if tok.kind != "punct" or tok.value != "(":
            continue
        close = match_close(tokens, i)
        if close < 0:
            continue
        k = _after_params(tokens, close)
        if k < 0 or k >= n or tokens[k].kind != "punct" or tokens[k].value not in ("{", "=>"):
            continue
        prev = tokens[i - 1] if i else None
        name: str | None
        if tokens[k].value == "=>":
            name = _assigned_name(tokens, i - 1)
        elif prev is None or prev.kind != "id":
            continue
        elif prev.value == "function":
            name = _assigned_name(tokens, i - 2)
        elif i >= 2 and tokens[i - 2].kind == "id" and tokens[i - 2].value == "function":
            name = prev.value
        elif prev.value in JS_KEYWORDS:
            continue
        else:
            name = prev.value  # method shorthand: `verifyOtp(code) {`
        span = _body(tokens, k)
        if span:
            out.append(JsFunc(name, _js_params(tokens, i), *span, tok.line))
    return out


def _own_range(fn: JsFunc, nested: dict[int, int]) -> Iterator[int]:
    """Token indexes of ``fn``'s body, skipping the bodies of functions nested in it."""
    j = fn.body_start + 1 if fn.body_end > fn.body_start else fn.body_start
    while j < fn.body_end:
        end = nested.get(j)
        if end is not None and j != fn.body_start:
            j = end + 1
            continue
        yield j
        j += 1


def _js_branch(tokens: Sequence[Token], start: int) -> tuple[int, int]:
    """``[start, end)`` of an ``if`` branch: a block or one statement."""
    if start < len(tokens) and tokens[start].value == "{" and tokens[start].kind == "punct":
        end = match_close(tokens, start)
        return (start + 1, end) if end > start else (start, start)
    j = start
    limit = min(len(tokens), start + _JS_STATEMENT_MAX)
    while j < limit:
        if tokens[j].kind == "punct":
            if tokens[j].value in (";", "}"):
                return start, j
            close = match_close(tokens, j)
            if close > j:
                j = close
        j += 1
    return start, j


def _js_succeeds(tokens: Sequence[Token], start: int, end: int) -> bool:
    for j in range(start, end):
        tok = tokens[j]
        if tok.kind != "id":
            continue
        if tok.value == "return" and j + 1 < end + 1 and j + 1 < len(tokens):
            if tokens[j + 1].value not in JS_FALSY_RETURNS:
                return True
        if tok.value == "next" and j + 1 < len(tokens) and tokens[j + 1].value == "(":
            if j == 0 or tokens[j - 1].value != ".":
                return True
    return False


def _js_name_at(tokens: Sequence[Token], j: int) -> bool:
    tok = tokens[j]
    return tok.kind == "id" and tok.value not in JS_NON_NAMES and tok.value not in JS_KEYWORDS


def _js_right_name(tokens: Sequence[Token], j: int) -> str | None:
    """The final component of a ``a.b.c`` chain starting at ``j`` that is not called or
    indexed."""
    if j >= len(tokens) or not _js_name_at(tokens, j):
        return None
    while j + 2 < len(tokens) and tokens[j + 1].value in (".", "?.") and tokens[j + 2].kind == "id":
        j += 2
    if j + 1 < len(tokens) and tokens[j + 1].value in ("(", "["):
        return None
    return tokens[j].value


def _js_compares(tokens: Sequence[Token], start: int, end: int) -> Iterator[int]:
    for j in range(max(start, 1), min(end, len(tokens) - 1)):
        tok = tokens[j]
        if tok.kind == "punct" and tok.value in ("===", "=="):
            yield j


def _js_bypass_in(tokens: Sequence[Token], fn: JsFunc, nested: dict[int, int]):
    for j in _own_range(fn, nested):
        tok = tokens[j]
        if tok.kind != "id" or tok.value != "if" or j + 1 >= len(tokens):
            continue
        open_ = j + 1
        close = match_close(tokens, open_)
        if close < 0:
            continue
        hits = list(_js_literal_compares(tokens, open_ + 1, close))
        if hits and _js_succeeds(tokens, *_js_branch(tokens, close + 1)):
            yield from hits


def _js_literal_compares(tokens: Sequence[Token], start: int, end: int):
    for k in _js_compares(tokens, start, end):
        left, right = tokens[k - 1], tokens[k + 1]
        for name_tok, lit_tok in ((left, right), (right, left)):
            literal = string_value(lit_tok)
            if (
                literal is not None
                and _is_bypass_literal(literal)
                and name_tok.kind == "id"
                and name_tok.value not in JS_NON_NAMES
            ):
                yield tokens[k].line, literal
                break


def _js_timing_in(tokens: Sequence[Token], fn: JsFunc, nested: dict[int, int]):
    for k in _own_range(fn, nested):
        tok = tokens[k]
        if tok.kind != "punct" or tok.value not in ("===", "==") or k == 0:
            continue
        if not _js_name_at(tokens, k - 1):
            continue
        left = tokens[k - 1].value
        right = _js_right_name(tokens, k + 1)
        if right and _match(TIMING_WORD, left) and _match(TIMING_WORD, right):
            yield tok.line


def _js_flags(tokens: Sequence[Token]) -> Iterator[tuple[int, int, str]]:
    """(token index of ``if``, line, flag) for an ``if`` reading ``req.*`` / ``request.*`` /
    ``process.env`` with a name like an MFA skip flag."""
    n = len(tokens)
    for j, tok in enumerate(tokens):
        if tok.kind != "id" or tok.value != "if" or j + 1 >= n:
            continue
        close = match_close(tokens, j + 1)
        if close < 0:
            continue
        reads = False
        flag: str | None = None
        for k in range(j + 2, close):
            t = tokens[k]
            after_dot = tokens[k - 1].value in (".", "?.")
            nxt = tokens[k + 1].value if k + 1 < n else ""
            if t.kind == "id" and not after_dot:
                if t.value in REQUEST_ROOTS and nxt in (".", "?.", "["):
                    reads = True
                elif t.value == "process" and nxt == "." and k + 2 < n:
                    reads = reads or tokens[k + 2].value == "env"
            text = t.value if t.kind == "id" else string_value(t)
            if flag is None and text and _match(FLAG_WORD, text):
                flag = text
        if reads and flag is not None:
            yield j, tok.line, flag


def _js_calls(tokens: Sequence[Token], fn: JsFunc) -> tuple[set[str], set[str]]:
    calls: set[str] = set()
    names: set[str] = set()
    for j in range(fn.body_start, min(fn.body_end, len(tokens))):
        tok = tokens[j]
        if tok.kind != "id" or tok.value in JS_KEYWORDS:
            continue
        names.add(tok.value)
        if j + 1 < len(tokens) and tokens[j + 1].value == "(":
            calls.add(tok.value)
    return calls, names


def _enclosing(funcs: Sequence[JsFunc], j: int) -> JsFunc | None:
    best: JsFunc | None = None
    for fn in funcs:
        if fn.body_start <= j < fn.body_end and (best is None or fn.body_start > best.body_start):
            best = fn
    return best


# --- code rules -----------------------------------------------------------------------------


@dataclass
class _OtpFunc:
    rel: str
    name: str | None


def _code_findings(
    inp: DetectorInput,
) -> tuple[list[RawFinding], list[_OtpFunc]]:
    """Bypass, timing and flag findings over every parsed file, and every OTP function."""
    out: list[RawFinding] = []
    otp_funcs: list[_OtpFunc] = []

    def add(rule_id: str, rel: str, line: int, sev: str, conf: str, slots: dict[str, str]):
        app = _app_of(rel, inp.apps)
        out.append(
            _finding(
                rule_id,
                rel,
                line,
                severity=sev,
                confidence=file_confidence(conf, rel),
                slots=slots,
                fw=None if app is None else app.framework,
            )
        )

    for rel in sorted(inp.corpus.py):
        module = inp.corpus.py[rel]
        for fn in _py_functions(module):
            if not _otp_function(fn.name, _py_params(fn)):
                continue
            otp_funcs.append(_OtpFunc(rel, fn.name))
            for line, literal in _py_bypass(fn):
                add(
                    OTP_BYPASS_CONSTANT,
                    rel,
                    line,
                    "high",
                    "high",
                    {"func": fn.name, "literal": literal},
                )
            for line in _py_timing(fn):
                add(OTP_COMPARE_TIMING, rel, line, "low", "medium", {"func": fn.name})
        for line, func, flag in _py_flags(module):
            add(
                BYPASS_FLAG, rel, line, "high", "medium", {"func": func or _base(rel), "flag": flag}
            )

    for rel in sorted(inp.corpus.js):
        tokens = inp.corpus.js[rel].tokens
        funcs = _js_functions(tokens)
        nested = {f.body_start: f.body_end for f in funcs}
        for fn in funcs:
            if not _otp_function(fn.name, fn.params):
                continue
            otp_funcs.append(_OtpFunc(rel, fn.name))
            label = fn.name or "an inline function"
            for line, literal in _js_bypass_in(tokens, fn, nested):
                add(
                    OTP_BYPASS_CONSTANT,
                    rel,
                    line,
                    "high",
                    "high",
                    {"func": label, "literal": literal},
                )
            for line in _js_timing_in(tokens, fn, nested):
                add(OTP_COMPARE_TIMING, rel, line, "low", "medium", {"func": label})
        for j, line, flag in _js_flags(tokens):
            fn = _enclosing(funcs, j)
            func = fn.name if fn is not None and fn.name else _base(rel)
            add(BYPASS_FLAG, rel, line, "high", "medium", {"func": func, "flag": flag})

    seen: set[tuple[str, str, int]] = set()
    unique: list[RawFinding] = []
    for f in out:
        key = (f.rule_id, f.file, f.line_start)
        if key not in seen:
            seen.add(key)
            unique.append(f)
    return unique, otp_funcs


def _base(rel: str) -> str:
    return rel.rsplit("/", 1)[-1]


# --- config ---------------------------------------------------------------------------------


def _config(flags: Sequence[ConfigFlag]) -> list[RawFinding]:
    """One finding per file at its first key that switches MFA off; ``details.keys`` lists
    every such key of the file."""
    by_file: dict[str, list[ConfigFlag]] = {}
    for flag in flags:
        if flag.key.rsplit(".", 1)[-1] in MFA_CONFIG_KEYS and truthy(flag.value) is False:
            by_file.setdefault(flag.file, []).append(flag)
    out: list[RawFinding] = []
    for file in sorted(by_file):
        hits = sorted(by_file[file], key=lambda f: f.line)
        keys = list(dict.fromkeys(f.key for f in hits))
        out.append(
            _finding(
                DISABLED_BY_CONFIG,
                file,
                hits[0].line,
                severity="medium",
                confidence=file_confidence("medium", file),
                slots={"file": file, "key": hits[0].key},
                fw=None,
                details={"keys": keys},
            )
        )
    return out


# --- password login without MFA -------------------------------------------------------------


class _Refs:
    """Per-run caches: functions by file and the calls / identifiers of each function, so many
    login routes in one file never re-walk it."""

    def __init__(self, corpus: Corpus) -> None:
        self.corpus = corpus
        self._py: dict[str, dict[str, list[_PyFunc]]] = {}
        self._js: dict[str, list[JsFunc]] = {}
        self._refs: dict[tuple[str, int], tuple[set[str], set[str]]] = {}

    def py_funcs(self, rel: str, module: PyModule) -> dict[str, list[_PyFunc]]:
        if rel not in self._py:
            table: dict[str, list[_PyFunc]] = {}
            for fn in _py_functions(module):
                table.setdefault(fn.name, []).append(fn)
            self._py[rel] = table
        return self._py[rel]

    def js_funcs(self, rel: str, tokens: Sequence[Token]) -> list[JsFunc]:
        if rel not in self._js:
            self._js[rel] = _js_functions(tokens)
        return self._js[rel]

    def py_refs(self, rel: str, fn: _PyFunc) -> tuple[set[str], set[str]]:
        key = (rel, id(fn))
        if key not in self._refs:
            self._refs[key] = _py_calls(fn.body)
        return self._refs[key]

    def js_refs(self, rel: str, tokens: Sequence[Token], fn: JsFunc) -> tuple[set[str], set[str]]:
        key = (rel, fn.body_start)
        if key not in self._refs:
            self._refs[key] = _js_calls(tokens, fn)
        return self._refs[key]


def _py_handler(table: dict[str, list[_PyFunc]], route: Route) -> _PyFunc | None:
    name = route.handler.rsplit(".", 1)[-1] if route.handler else None
    if name is not None:
        candidates = table.get(name, [])
    else:
        candidates = [f for fns in table.values() for f in fns if f.lineno == route.handler_line]
    for fn in candidates:
        if fn.lineno == route.handler_line:
            return fn
    return candidates[0] if candidates else None


def _js_handler(funcs: Sequence[JsFunc], route: Route) -> JsFunc | None:
    name = route.handler.rsplit(".", 1)[-1] if route.handler else None
    if name:
        for fn in funcs:
            if fn.name == name:
                return fn
    last = max(route.line, route.handler_line or route.line)
    for fn in funcs:
        if route.line <= fn.line <= last:
            return fn
    return None


def _handler_refs(route: Route, refs: _Refs) -> tuple[set[str], set[str]]:
    """(called names, identifiers) of the route's handler and of the functions it calls in the
    same file (one level)."""
    rel = route.file
    module = refs.corpus.py.get(rel)
    if module is not None:
        table = refs.py_funcs(rel, module)
        fn = _py_handler(table, route)
        if fn is None:
            return set(), set()
        own_calls, own_names = refs.py_refs(rel, fn)
        calls, names = set(own_calls), set(own_names)
        for callee in own_calls:
            for other in table.get(callee, [])[:1]:
                if other is not fn:
                    more_calls, more_names = refs.py_refs(rel, other)
                    calls |= more_calls
                    names |= more_names
        return calls, names
    stream = refs.corpus.js.get(rel)
    if stream is None:
        return set(), set()
    funcs = refs.js_funcs(rel, stream.tokens)
    jfn = _js_handler(funcs, route)
    if jfn is None:
        return set(), set()
    own_calls, own_names = refs.js_refs(rel, stream.tokens, jfn)
    calls, names = set(own_calls), set(own_names)
    by_name = {f.name: f for f in reversed(funcs) if f.name}  # first definition wins
    for callee in own_calls:
        other = by_name.get(callee)
        if other is not None and other is not jfn:
            more_calls, more_names = refs.js_refs(rel, stream.tokens, other)
            calls |= more_calls
            names |= more_names
    return calls, names


def _password_logins(inp: DetectorInput, otp_funcs: Sequence[_OtpFunc]) -> list[RawFinding]:
    out: list[RawFinding] = []
    refs = _Refs(inp.corpus)
    for app in inp.apps:
        routes = [r for r in inp.routes if r.app_id == app.id]
        handlers = [r for r in routes if r.login_handler]
        logins = sorted(
            (r for r in handlers if "reads_password" in r.markers), key=lambda r: (r.file, r.line)
        )
        if not logins or app.mfa_markers:
            continue
        called: set[str] = set()
        second_factor = False
        login_ids = {id(r) for r in logins}
        for r in handlers:
            calls, names = _handler_refs(r, refs)
            called |= calls
            if id(r) in login_ids and any(_names_second_factor(n) for n in names):
                second_factor = True
        if second_factor:
            continue
        helpers: list[str] = []
        for f in otp_funcs:
            sub = _rel_under(f.rel, app.root)
            if sub is None or not f.name or f.name in called:
                continue
            ref = f"{sub}:{f.name}"
            if ref not in helpers:
                helpers.append(ref)
        first, rest = logins[0], logins[1:]
        details = {
            "login_routes": [route_ref(r) for r in rest],
            "otp_helpers": helpers[:OTP_HELPERS_MAX],
        }
        if app.idp:
            out.append(
                route_finding(
                    PASSWORD_LOGIN_WITHOUT_MFA,
                    first,
                    severity="info",
                    confidence=route_confidence("medium", first),
                    slots={"idp": ", ".join(app.idp)},
                    variant="idp",
                    details=details,
                )
            )
            continue
        admin = any("admin" in r.classes for r in routes)
        out.append(
            route_finding(
                PASSWORD_LOGIN_WITHOUT_MFA,
                first,
                severity="high" if admin else "medium",
                confidence=route_confidence("medium", first),
                details=details,
            )
        )
    return out


def run(inp: DetectorInput) -> list[RawFinding]:
    out, otp_funcs = _code_findings(inp)
    out.extend(_config(inp.config))
    out.extend(_password_logins(inp, otp_funcs))
    return out
