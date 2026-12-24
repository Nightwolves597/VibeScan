"""The analyzer's rule registry: titles, CWEs and remediation text (spec §6.0–§6.5).

The parent renders every title and remediation from these templates; text taken from the
upload appears only inside the documented ``{slots}``, each cut by ``strip_controls``.
Remediation is plain text (``"<why>\\n\\n<fix>\\n\\nSee: <url>"``); the results page shows it
as Why / Fix / link and does not render markup.
"""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field

from app.analyzers.textutil import strip_controls

SLOT_MAX = 120
TITLE_MAX = 200

SUFFIXES = {
    "edge_limit": " (a proxy may limit it)",
    "edge_auth": " (a proxy may require sign-in)",
    "limiter_unapplied": " — limiter imported but not applied",
}


@dataclass(frozen=True)
class RuleSpec:
    rule_id: str
    cwe: str
    titles: dict[str, str]  # variant ("default", ...) -> template with {slots}
    why: str
    fix: dict[str, str]  # framework key or "*" -> text
    see: str
    variant_cwe: dict[str, str] = field(default_factory=dict)
    variant_why: dict[str, str] = field(default_factory=dict)
    variant_fix: dict[str, str] = field(default_factory=dict)

    @property
    def category(self) -> str:
        return self.rule_id.split(".")[1]


# --- See links (OWASP) -------------------------------------------------------------------

_CS = "https://cheatsheetseries.owasp.org/cheatsheets/"
SEE_AUTHENTICATION = _CS + "Authentication_Cheat_Sheet.html"
SEE_MFA = _CS + "Multifactor_Authentication_Cheat_Sheet.html"
SEE_ACCESS_CONTROL = "https://owasp.org/Top10/A01_2021-Broken_Access_Control/"
SEE_SESSION = _CS + "Session_Management_Cheat_Sheet.html"
SEE_CORS = _CS + "HTML5_Security_Cheat_Sheet.html#cross-origin-resource-sharing"
SEE_ERROR_HANDLING = _CS + "Error_Handling_Cheat_Sheet.html"
SEE_ATTACK_SURFACE = _CS + "Attack_Surface_Analysis_Cheat_Sheet.html"
SEE_NETWORK = _CS + "Network_Segmentation_Cheat_Sheet.html"
SEE_DJANGO = _CS + "Django_Security_Cheat_Sheet.html"

# --- Shared fix texts ----------------------------------------------------------------------

_LOCKOUT = (
    " Also lock or slow the account after repeated failures, and return the same error for"
    " unknown users and wrong passwords."
)
_LIMIT_FIX = {
    "flask": 'Add Flask-Limiter and decorate the route: @limiter.limit("5 per minute; 20 per'
    ' hour").' + _LOCKOUT,
    "fastapi": 'Add slowapi and decorate the route: @limiter.limit("5/minute") (the handler'
    " needs a request: Request parameter)." + _LOCKOUT,
    "django": 'Add django-ratelimit and decorate the view: @ratelimit(key="ip", rate="5/m",'
    " block=True)." + _LOCKOUT,
    "express": 'Add express-rate-limit to the route: app.post("/login", rateLimit({ windowMs:'
    " 60_000, limit: 5 }), handler)." + _LOCKOUT,
    "nextjs": "Check a limit at the top of the handler with @upstash/ratelimit: const {"
    ' success } = await ratelimit.limit(ip); if (!success) return new Response("Too many'
    ' attempts", { status: 429 }).' + _LOCKOUT,
    "sveltekit": "Add sveltekit-rate-limiter: const limiter = new RateLimiter({ IP: [5,"
    ' "m"] }), then if (await limiter.isLimited(event)) error(429) in the handler or'
    " action." + _LOCKOUT,
    "nuxt": "Add nuxt-security and give the route a tight limit in routeRules: { security: {"
    " rateLimiter: { tokensPerInterval: 5, interval: 60000 } } }." + _LOCKOUT,
    "*": "Put a rate limiter on the route: about 5 attempts per minute and 20 per hour for"
    " each client and each account." + _LOCKOUT,
}

_PUBLIC = " If the route is public on purpose, say so in a comment and keep it read-only."
_AUTH_FIX_CORE = {
    "flask": "Add a sign-in check: decorate the route with @login_required (Flask-Login), or"
    " check the session in a before_request hook for the whole blueprint.",
    "fastapi": "Add a sign-in check: user = Depends(get_current_user) on the route, or"
    " dependencies=[Depends(get_current_user)] on the APIRouter.",
    "django": "Add a sign-in check: @login_required on the view (LoginRequiredMixin for class"
    " views), or LoginRequiredMiddleware for the whole site.",
    "express": "Add a sign-in check: a requireAuth middleware before the router"
    ' (app.use("/api", requireAuth, router)) or on the route itself.',
    "nextjs": "Add a sign-in check: call getServerSession (or auth()) at the top of the handler"
    " and return 401 without a session, or protect the path in middleware.ts.",
    "sveltekit": "Add a sign-in check: reject requests without event.locals.user for this path"
    " in the handle hook of hooks.server.ts, or check locals.user in the handler and throw"
    " error(401).",
    "nuxt": "Add a sign-in check: await requireUserSession(event) at the top of the handler,"
    " or a server/middleware/auth.ts that rejects requests without a session.",
    "*": "Add a sign-in check to the route, its router or the app, and reject callers without"
    " a valid session or token with 401.",
}
_AUTH_FIX = {fw: text + _PUBLIC for fw, text in _AUTH_FIX_CORE.items()}
_ADMIN_FIX = {
    fw: text + " Then check that the user is an admin (a role or permission), not just signed in."
    for fw, text in _AUTH_FIX_CORE.items()
}

_MFA_STEP = {
    "flask": "Add a second step after the password check, e.g. a TOTP code checked with"
    " pyotp.TOTP(user.otp_secret).verify(code, valid_window=1), or WebAuthn, and mark the"
    " session as signed in only after it passes.",
    "fastapi": "Add a second step after the password check, e.g. a TOTP code checked with"
    " pyotp.TOTP(user.otp_secret).verify(code, valid_window=1), or WebAuthn, and issue the"
    " session or token only after it passes.",
    "django": "Add django-otp, django-two-factor-auth or allauth.mfa and require a verified"
    " device before the session counts as signed in.",
    "express": "Add a TOTP step with otplib (authenticator.check(code, secret)) or a WebAuthn"
    " step with @simplewebauthn/server, and set the signed-in session only after it passes.",
    "*": "Add a second step after the password check (a TOTP code from an authenticator app"
    " or a WebAuthn key) and treat the user as signed in only after it passes.",
}
for _fw in ("nextjs", "sveltekit", "nuxt"):
    _MFA_STEP[_fw] = _MFA_STEP["express"]

_CODE_COMPARE_PY = (
    "Compare codes in constant time: hmac.compare_digest(expected, supplied) (or"
    " secrets.compare_digest)."
)
_CODE_COMPARE_JS = (
    "Compare codes in constant time: crypto.timingSafeEqual(Buffer.from(expected),"
    " Buffer.from(supplied)), after checking that both have the same length."
)

_COOKIE_FIX = {
    "flask": "Set the session cookie flags: app.config.update(SESSION_COOKIE_SECURE=True,"
    ' SESSION_COOKIE_HTTPONLY=True, SESSION_COOKIE_SAMESITE="Lax").',
    "django": "In settings: SESSION_COOKIE_SECURE = True, CSRF_COOKIE_SECURE = True,"
    ' SESSION_COOKIE_HTTPONLY = True and SESSION_COOKIE_SAMESITE = "Lax".',
    "fastapi": "Add the session middleware with https_only=True:"
    " app.add_middleware(SessionMiddleware, secret_key=..., https_only=True,"
    ' same_site="lax").',
    "express": "Set the cookie options: session({ cookie: { secure: true, httpOnly: true,"
    ' sameSite: "lax" }, saveUninitialized: false }) (with app.set("trust proxy", 1) behind a'
    " proxy); for cookie-session use cookieSession({ secure: true, httpOnly: true, sameSite:"
    ' "lax" }).',
    "*": "Mark the session cookie Secure and HttpOnly and set SameSite=Lax.",
}

_TOKEN_COOKIE_PY = (
    "Set the flags where the cookie is written: set_cookie(name, value, httponly=True,"
    ' secure=True, samesite="Lax").'
)
_TOKEN_COOKIE_FIX = {
    "flask": _TOKEN_COOKIE_PY,
    "fastapi": _TOKEN_COOKIE_PY,
    "django": _TOKEN_COOKIE_PY,
    "express": "Set the flags where the cookie is written: res.cookie(name, value, { httpOnly:"
    ' true, secure: true, sameSite: "lax" }).',
    "nextjs": "Set the flags where the cookie is written: cookies().set(name, value, {"
    ' httpOnly: true, secure: true, sameSite: "lax" }).',
    "sveltekit": "Set the flags where the cookie is written: event.cookies.set(name, value, {"
    ' path: "/", httpOnly: true, secure: true, sameSite: "lax" }).',
    "nuxt": "Set the flags where the cookie is written: setCookie(event, name, value, {"
    ' httpOnly: true, secure: true, sameSite: "lax" }).',
    "*": "Set HttpOnly, Secure and SameSite=Lax on the cookie where it is written.",
}


def _rate(name: str, cwe: str, label: str, why: str) -> RuleSpec:
    fw = "{fw} " if name == "login" else ""
    return RuleSpec(
        rule_id=f"vibescan.rate_limit.{name}_unlimited",
        cwe=cwe,
        titles={"default": "{route} has no rate limit (" + fw + label + "){suffix}"},
        why=why,
        fix=_LIMIT_FIX,
        see=SEE_AUTHENTICATION,
    )


_SPECS: tuple[RuleSpec, ...] = (
    # --- rate_limit (spec §6.1) ---
    _rate(
        "login",
        "CWE-307",
        "login",
        "Anyone can try passwords against this endpoint as fast as the server answers."
        " Automated tools test thousands of leaked passwords per minute, so one reused password"
        " is enough.",
    ),
    _rate(
        "reset",
        "CWE-307",
        "password reset",
        "Anyone can request and try password-reset codes against this endpoint as fast as the"
        " server answers. Guessing a 6-digit code takes at most a million tries, and every"
        " request can also flood a user's inbox.",
    ),
    _rate(
        "otp",
        "CWE-307",
        "one-time code check",
        "Anyone can try one-time codes against this endpoint as fast as the server answers."
        " Guessing a 6-digit code takes at most a million tries, which a script gets through"
        " in minutes.",
    ),
    _rate(
        "signup",
        "CWE-799",
        "sign-up",
        "Anyone can create accounts through this endpoint as fast as the server answers. Bots"
        " use open sign-up forms to mass-create fake accounts and to find out which emails are"
        " already registered.",
    ),
    _rate(
        "payment",
        "CWE-799",
        "payment",
        "Anyone can submit this payment endpoint as fast as the server answers. Card-testing"
        " bots use payment forms to check stolen cards, which leaves you with the fees and the"
        " chargebacks.",
    ),
    RuleSpec(
        rule_id="vibescan.rate_limit.auth_global_only",
        cwe="CWE-307",
        titles={"default": "{route} only has the app-wide rate limit"},
        why="Only the app-wide limit protects this sign-in endpoint. App-wide limits are set"
        " high for normal browsing, so an attacker still gets far more password or code guesses"
        " than any person needs.",
        fix=_LIMIT_FIX,
        see=SEE_AUTHENTICATION,
    ),
    RuleSpec(
        rule_id="vibescan.rate_limit.disabled_by_config",
        cwe="CWE-799",
        titles={"default": "Rate limiting is switched off in {file}"},
        why="The config switches rate limiting off, so sign-in and other sensitive endpoints"
        " accept unlimited attempts wherever this setting is used.",
        fix={
            "*": "Set the flag back to on (or remove it so the default applies) and keep a"
            " per-route limit on sign-in, password-reset and one-time-code endpoints, for"
            " example 5 attempts per minute."
        },
        see=SEE_AUTHENTICATION,
    ),
    # --- mfa (spec §6.2) ---
    RuleSpec(
        rule_id="vibescan.mfa.otp_bypass_constant",
        cwe="CWE-287",
        titles={"default": "{func} accepts the fixed code {literal} (MFA bypass)"},
        why="A fixed code that always works turns the second factor off for anyone who reads"
        " the code, the git history or a leaked build.",
        fix={
            "*": "Delete the shortcut. For testing, inject a fake verifier in tests instead of"
            " a magic value in production code, and verify codes with"
            " pyotp.TOTP(secret).verify(code, valid_window=1) / otplib.authenticator.check."
        },
        see=SEE_MFA,
    ),
    RuleSpec(
        rule_id="vibescan.mfa.otp_compare_timing",
        cwe="CWE-208",
        titles={"default": "One-time code compared with == in {func}"},
        why="Comparing a secret code with == stops at the first wrong character, so response"
        " times can leak how much of a guess was right.",
        fix={
            "flask": _CODE_COMPARE_PY,
            "fastapi": _CODE_COMPARE_PY,
            "django": _CODE_COMPARE_PY,
            "express": _CODE_COMPARE_JS,
            "nextjs": _CODE_COMPARE_JS,
            "sveltekit": _CODE_COMPARE_JS,
            "nuxt": _CODE_COMPARE_JS,
            "*": "Compare codes in constant time: hmac.compare_digest(expected, supplied) in"
            " Python, crypto.timingSafeEqual(Buffer.from(expected), Buffer.from(supplied)) in"
            " Node after checking that both have the same length.",
        },
        see=SEE_MFA,
    ),
    RuleSpec(
        rule_id="vibescan.mfa.disabled_by_config",
        cwe="CWE-308",
        titles={"default": "MFA is switched off in {file} ({key}: false)"},
        why="The config switches the second factor off, so a stolen or guessed password is"
        " enough to take over an account.",
        fix={
            "*": "Turn the setting back on (or remove it so MFA is required) and make sure a"
            " test-only override can never ship in a production config."
        },
        see=SEE_MFA,
    ),
    RuleSpec(
        rule_id="vibescan.mfa.bypass_flag",
        cwe="CWE-287",
        titles={"default": "{func} skips the second factor when {flag} is set"},
        why="A request value or environment variable that skips the second factor lets anyone"
        " who learns its name sign in with just a password.",
        fix={
            "*": "Remove the skip flag from production code. If tests need it, inject a fake"
            " verifier in the test setup instead."
        },
        see=SEE_MFA,
    ),
    RuleSpec(
        rule_id="vibescan.mfa.password_login_without_mfa",
        cwe="CWE-308",
        titles={
            "default": "{route} logs users in with a password only — no second factor",
            "idp": "Sign-in is handled by {idp}; check that it enforces MFA",
        },
        why="Users sign in with a password alone, so one leaked or reused password is enough to"
        " take over an account.",
        fix=_MFA_STEP,
        see=SEE_MFA,
        variant_why={
            "idp": "Sign-in is handed to an identity provider. Whether users need a second"
            " factor is decided in that provider's settings, not in this code."
        },
        variant_fix={
            "idp": "In the provider's dashboard, require MFA (at least for admins) and check"
            " that every sign-in path of the app goes through the provider."
        },
    ),
    # --- api_auth (spec §6.3) ---
    RuleSpec(
        rule_id="vibescan.api_auth.no_auth_layer",
        cwe="CWE-306",
        titles={
            "default": "No route of this {fw} app checks who is calling ({n} routes, {m} change"
            " data){suffix}"
        },
        why="None of this app's routes checks who is calling, so every endpoint, including the"
        " ones that change data, is open to anyone who can reach the server.",
        fix=_AUTH_FIX,
        see=SEE_ACCESS_CONTROL,
    ),
    RuleSpec(
        rule_id="vibescan.api_auth.admin_route_unauthenticated",
        cwe="CWE-862",
        titles={"default": "Admin route {route} has no sign-in check{suffix}"},
        why="This admin endpoint has no sign-in check, so anyone who finds the URL gets what it"
        " offers admins.",
        fix=_ADMIN_FIX,
        see=SEE_ACCESS_CONTROL,
    ),
    RuleSpec(
        rule_id="vibescan.api_auth.mutating_route_unauthenticated",
        cwe="CWE-306",
        titles={"default": "{route} changes data without a sign-in check{suffix}"},
        why="Anyone who finds this URL can call it; nothing in the route, its router or the app"
        " checks who the caller is.",
        fix=_AUTH_FIX,
        see=SEE_ACCESS_CONTROL,
    ),
    RuleSpec(
        rule_id="vibescan.api_auth.sensitive_get_unauthenticated",
        cwe="CWE-862",
        titles={"default": "{route} returns {class} data without a sign-in check{suffix}"},
        why="This endpoint returns data without checking who is asking, so anyone who finds the"
        " URL can read it.",
        fix=_AUTH_FIX,
        see=SEE_ACCESS_CONTROL,
    ),
    RuleSpec(
        rule_id="vibescan.api_auth.webhook_unverified",
        cwe="CWE-345",
        titles={"default": "Webhook {route} does not verify the sender's signature"},
        why="Nothing checks that requests to this webhook really come from the sender, so"
        " anyone can post forged payment or account events and the app acts on them.",
        fix={
            "*": "Verify the signature header before trusting the body: for Stripe use"
            " stripe.Webhook.construct_event(payload, sig_header, secret) in Python or"
            " stripe.webhooks.constructEvent(rawBody, sig, secret) in Node; for other senders"
            " compute an HMAC of the raw body with the shared secret and compare it with"
            " hmac.compare_digest / crypto.timingSafeEqual."
        },
        see=SEE_ACCESS_CONTROL,
    ),
    # --- session (spec §6.4) ---
    RuleSpec(
        rule_id="vibescan.session.cookie_insecure_config",
        cwe="CWE-614",
        titles={"default": "Session cookie settings in {file} let the cookie leak ({settings})"},
        why="Without HttpOnly any script on the page (one XSS is enough) can read the session"
        " cookie; without Secure it travels over plain HTTP.",
        fix=_COOKIE_FIX,
        see=SEE_SESSION,
        variant_cwe={"httponly_only": "CWE-1004"},
    ),
    RuleSpec(
        rule_id="vibescan.session.token_cookie_flags",
        cwe="CWE-1004",
        titles={"default": "Cookie {name} holds a session token without {missing}"},
        why="This cookie carries a session or access token. Without HttpOnly any script on the"
        " page can read it; without Secure it travels over plain HTTP.",
        fix=_TOKEN_COOKIE_FIX,
        see=SEE_SESSION,
        variant_cwe={"secure_only": "CWE-614"},
    ),
    RuleSpec(
        rule_id="vibescan.session.long_lifetime",
        cwe="CWE-613",
        titles={"default": "Sessions last {days} days"},
        why="A session that lasts this long stays valid for weeks or months on a lost laptop, a"
        " shared computer or in a stolen cookie.",
        fix={
            "django": "Lower SESSION_COOKIE_AGE to 14 days or less (60 * 60 * 24 * 14) and"
            " expire idle sessions sooner.",
            "flask": "Lower PERMANENT_SESSION_LIFETIME to timedelta(days=30) or less, ideally"
            " hours for sensitive apps.",
            "fastapi": "Lower the SessionMiddleware max_age to 30 days or less"
            " (max_age=60 * 60 * 24 * 30).",
            "express": "Lower cookie.maxAge to 30 days or less (maxAge: 30 * 24 * 60 * 60 *"
            " 1000) and add an idle timeout with rolling: true.",
            "*": "Keep sessions to 30 days or less, expire idle ones sooner, and ask for the"
            " password again before sensitive actions.",
        },
        see=SEE_SESSION,
    ),
    RuleSpec(
        rule_id="vibescan.session.fixation_on_login",
        cwe="CWE-384",
        titles={"default": "{route} keeps the pre-login session id (session fixation)"},
        why="The session id from before sign-in stays valid after it, so someone who planted or"
        " saw that id before the login is signed in as the user.",
        fix={
            "express": "Call req.session.regenerate() after the password check and write the"
            " user into the new session inside its callback.",
            "django": "Use django.contrib.auth.login(request, user), which rotates the session"
            " key, or call request.session.cycle_key() before writing the user.",
            "flask": "Call session.clear() before writing the user into the session"
            " (Flask-Session keeps the old id otherwise), or regenerate the session id with"
            " your session extension.",
            "*": "Give the user a new session id at sign-in: drop the old session and write the"
            " user into a fresh one.",
        },
        see=SEE_SESSION,
    ),
    # --- exposure (spec §6.5) ---
    RuleSpec(
        rule_id="vibescan.exposure.debug_mode",
        cwe="CWE-489",
        titles={
            "default": "Debug mode is on in {file} ({fw})",
            "config": "Debug mode is on in {file}",
        },
        why="The Werkzeug debugger runs Python typed into the error page; on 0.0.0.0 anyone on"
        " the network can use it. Other frameworks' debug modes show code, settings and secrets"
        " on their error pages.",
        fix={
            "flask": "Read the flag from the environment and default to off:"
            ' app.run(debug=os.environ.get("FLASK_DEBUG") == "1").',
            "django": "Read the flag from the environment and default to off:"
            ' DEBUG = os.environ.get("DJANGO_DEBUG") == "1".',
            "fastapi": "Read the flag from the environment and default to off:"
            ' FastAPI(debug=os.environ.get("APP_DEBUG") == "1").',
            "*": "Read the debug flag from the environment and default to off.",
        },
        see=SEE_ERROR_HANDLING,
        variant_why={
            "config": "This config file turns debug mode on; wherever it is deployed, error"
            " pages and logs can show code, settings and secrets."
        },
        variant_fix={
            "config": "Set debug to false here and switch it on only through a local override"
            " that is not committed."
        },
    ),
    RuleSpec(
        rule_id="vibescan.exposure.debug_route",
        cwe="CWE-489",
        titles={"default": "Debug route {route} is reachable without sign-in"},
        why="This debug endpoint is reachable without signing in, so anyone who finds the URL"
        " can use it, and debug routes often seed data, run commands or show internals.",
        fix={
            "*": "Remove the route from production builds (register it only when a debug flag"
            " read from the environment is on), or put an admin sign-in check in front of it."
        },
        see=SEE_ATTACK_SURFACE,
    ),
    RuleSpec(
        rule_id="vibescan.exposure.admin_console_config",
        cwe="CWE-1188",
        titles={
            "default": "Admin console is enabled in {file}",
            "default_creds": "Admin console is enabled in {file} with default credentials",
        },
        why="The config turns an admin console on; anyone who finds its path can try to get in.",
        fix={
            "*": "Switch the console off in production configs. If you need it, protect it with"
            " a strong, unique password read from an environment variable or a secret store,"
            " and limit who can reach it (VPN or an IP allowlist)."
        },
        see=SEE_ATTACK_SURFACE,
        variant_cwe={"default_creds": "CWE-1392"},
        variant_why={
            "default_creds": "The admin console is on and uses a well-known default password,"
            " which is the first thing attackers try."
        },
    ),
    RuleSpec(
        rule_id="vibescan.exposure.cors_wildcard",
        cwe="CWE-942",
        titles={
            "default": "CORS allows every origin ({file})",
            "credentials": "CORS lets any site call this API with the user's cookies ({file})",
        },
        why="Any website can call this API from a visitor's browser. Browsers refuse to send"
        " cookies to a * origin today, but one edit to reflect the caller's origin lets any site"
        " act as the logged-in user.",
        fix={
            "*": "List the exact origins that may call the API"
            ' (allow_origins=["https://shop.example"]) and keep allow_credentials off unless'
            " those origins need cookies."
        },
        see=SEE_CORS,
        variant_why={
            "credentials": "Any website the user visits can call this API as the logged-in user"
            " and read the answers."
        },
    ),
    RuleSpec(
        rule_id="vibescan.exposure.bind_all_interfaces",
        cwe="CWE-1327",
        titles={"default": "Server listens on every network interface"},
        why="Listening on 0.0.0.0 (or ::) makes the server reachable from every network the"
        " machine is on, not just this computer; on public Wi-Fi that includes strangers.",
        fix={
            "flask": 'Bind to 127.0.0.1 for local runs (app.run(host="127.0.0.1")) and read the'
            " host from the environment for deployments.",
            "fastapi": "Bind to 127.0.0.1 for local runs (uvicorn.run(app,"
            ' host="127.0.0.1")) and read the host from the environment for deployments.',
            "express": 'Bind to 127.0.0.1 for local runs (app.listen(port, "127.0.0.1")) and'
            " read the host from the environment for deployments.",
            "*": "Bind to 127.0.0.1 for local runs and read the host from the environment for"
            " deployments; containers may keep 0.0.0.0 behind a published port.",
        },
        see=SEE_NETWORK,
    ),
    RuleSpec(
        rule_id="vibescan.exposure.allowed_hosts_wildcard",
        cwe="CWE-16",
        titles={"default": "Django accepts any Host header"},
        why='With "*" in ALLOWED_HOSTS Django trusts whatever Host header a caller sends, which'
        " lets attackers poison password-reset links and caches.",
        fix={
            "*": 'List the real host names: ALLOWED_HOSTS = ["shop.example",'
            ' "www.shop.example"], read from the environment for each deployment.'
        },
        see=SEE_DJANGO,
    ),
    RuleSpec(
        rule_id="vibescan.exposure.directory_listing",
        cwe="CWE-548",
        titles={"default": "Directory listing is switched on for {mount}"},
        why="Directory listing shows every file in the folder to anyone, including backups,"
        " config files and uploads you did not mean to publish.",
        fix={
            "express": "Remove serve-index and keep express.static with its defaults"
            ' (dotfiles: "ignore").',
            "django": "Drop show_indexes=True from django.views.static.serve and let your web"
            " server serve static files in production.",
            "fastapi": 'Mount StaticFiles on a dedicated folder (StaticFiles(directory="static")),'
            " never the app root.",
            "*": "Switch directory listing off and serve only a dedicated public folder.",
        },
        see=SEE_ATTACK_SURFACE,
    ),
)

RULES: dict[str, RuleSpec] = {spec.rule_id: spec for spec in _SPECS}


class _Slots(dict):
    """Missing slots render empty, so a malformed child document can never raise here."""

    def __missing__(self, key: str) -> str:
        return ""


def route_label(methods: Sequence[str], path: str) -> str:
    """``"POST /login"``; methods joined with ``/``, ``*`` spelled ``ANY``."""
    verbs = "/".join("ANY" if m == "*" else m for m in methods) or "ANY"
    return f"{verbs} {path}"


def render_title(rule_id: str, slots: Mapping[str, str], variant: str | None = None) -> str:
    """The rule's title for ``variant`` (``default`` otherwise) with every slot value passed
    through ``strip_controls(…, 120)``; ``suffix`` names a ``SUFFIXES`` entry. ≤ 200 chars."""
    spec = RULES[rule_id]
    template = spec.titles.get(variant or "default", spec.titles["default"])
    values = _Slots({k: strip_controls(str(v), SLOT_MAX) for k, v in slots.items()})
    values["suffix"] = SUFFIXES.get(str(slots.get("suffix", "")), "")
    return strip_controls(template.format_map(values), TITLE_MAX)


def render_remediation(rule_id: str, fw: str | None, variant: str | None = None) -> str:
    """``"<why>\\n\\n<fix>\\n\\nSee: <url>"``; the fix is the framework's own, else ``*``."""
    spec = RULES[rule_id]
    why = spec.variant_why.get(variant, spec.why) if variant else spec.why
    if variant and variant in spec.variant_fix:
        fix = spec.variant_fix[variant]
    else:
        fix = spec.fix.get(fw or "*", spec.fix["*"])
    return f"{why}\n\n{fix}\n\nSee: {spec.see}"


def rule_cwe(rule_id: str, variant: str | None = None) -> str:
    spec = RULES[rule_id]
    return spec.variant_cwe.get(variant, spec.cwe) if variant else spec.cwe
