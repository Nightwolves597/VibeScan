"""Loopback-only API guards (host, custom header, Sec-Fetch-Site, content type) and headers.

These middlewares are pure ASGI so they never interfere with streaming uploads or contextvars.
"""

import re

from fastapi.responses import JSONResponse
from starlette.datastructures import Headers, MutableHeaders
from starlette.types import ASGIApp, Message, Receive, Scope, Send

from app.errors import UPLOAD_TOO_LARGE_HINT, UPLOAD_TOO_LARGE_MESSAGE, error_response

ALLOWED_HOSTS = {"127.0.0.1", "localhost", "[::1]"}
CLIENT_HEADER = "x-vibescan"  # value must be "1"
MUTATING = {"POST", "PUT", "PATCH", "DELETE"}
ALLOWED_FETCH_SITES = {"same-origin", "none"}
ALLOWED_BODY_TYPES = {"application/json", "multipart/form-data"}

CSP = (
    "default-src 'self'; script-src 'self' 'wasm-unsafe-eval'; style-src 'self' 'unsafe-inline'; "
    "img-src 'self' data: blob:; font-src 'self' data:; connect-src 'self'; "
    "worker-src 'self' blob:"
)
SECURITY_HEADERS: dict[str, str] = {
    "Content-Security-Policy": CSP,
    "X-Content-Type-Options": "nosniff",
    "Referrer-Policy": "no-referrer",
    "X-Frame-Options": "DENY",
}
API_PREFIX = "/api"
REVALIDATE_METHODS = {"GET", "HEAD"}


_HOST_RE = re.compile(r"(?P<host>\[[0-9a-f:.]+\]|[^\[\]:\s]+)(?::\d+)?")


def host_without_port(host_header: str) -> str:
    """The host part of `host`, `host:port`, `[ipv6]` or `[ipv6]:port`; "" for anything else."""
    match = _HOST_RE.fullmatch(host_header.strip().lower())
    return match["host"] if match else ""


def _is_api_path(path: str) -> bool:
    return path == API_PREFIX or path.startswith(API_PREFIX + "/")


def _media_type_allowed(content_type: str) -> bool:
    media_type = content_type.split(";", 1)[0].strip().lower()
    if media_type in ALLOWED_BODY_TYPES:
        return True
    return media_type.startswith("application/") and media_type.endswith("+json")


def _has_body(headers: Headers) -> bool:
    if "transfer-encoding" in headers:
        return True
    return headers.get("content-length", "0").strip() != "0"


class LocalOnlyMiddleware:
    def __init__(self, app: ASGIApp) -> None:
        self.app = app

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] == "websocket":
            # VibeScan v1 has no WebSocket routes: refuse every handshake (HTTP 403 / close 1008).
            await receive()
            await send({"type": "websocket.close", "code": 1008})
            return
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return
        rejection = self.check(scope.get("method", "GET").upper(), Headers(scope=scope))
        if rejection is not None:
            await rejection(scope, receive, send)
            return
        await self.app(scope, receive, send)

    @staticmethod
    def check(method: str, headers: Headers) -> JSONResponse | None:
        if host_without_port(headers.get("host", "")) not in ALLOWED_HOSTS:
            return error_response(
                400,
                "bad_host",
                "Unexpected Host header",
                "Open VibeScan at http://127.0.0.1:<port> only",
            )
        if method in MUTATING and headers.get(CLIENT_HEADER) != "1":
            return error_response(
                403,
                "missing_client_header",
                "Missing X-VibeScan header",
                "Only the VibeScan web app may change data",
            )
        fetch_site = headers.get("sec-fetch-site")
        if fetch_site is not None and fetch_site.strip().lower() not in ALLOWED_FETCH_SITES:
            return error_response(
                403,
                "cross_site_blocked",
                "Cross-site request blocked",
                "Requests must come from the VibeScan page itself",
            )
        if method in MUTATING and _has_body(headers):
            if not _media_type_allowed(headers.get("content-type", "")):
                return error_response(
                    415,
                    "unsupported_media_type",
                    "Unsupported Content-Type",
                    "Send application/json or multipart/form-data",
                )
        return None


class BodyLimitEnvelopeMiddleware:
    """Answer an oversized Content-Length with the JSON envelope before Starlette's limit does.

    RequestBodyLimitMiddleware replies with plain text when Content-Length is over the limit;
    this sits just outside it. The byte-counting limit stays as the backstop for chunked bodies.
    """

    def __init__(self, app: ASGIApp, max_body_size: int) -> None:
        self.app = app
        self.max_body_size = max_body_size

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] == "http":
            declared = Headers(scope=scope).get("content-length", "").strip()
            if declared.isdigit() and int(declared) > self.max_body_size:
                response = error_response(
                    413, "upload_too_large", UPLOAD_TOO_LARGE_MESSAGE, UPLOAD_TOO_LARGE_HINT
                )
                await response(scope, receive, send)
                return
        await self.app(scope, receive, send)


class SecurityHeadersMiddleware:
    def __init__(self, app: ASGIApp) -> None:
        self.app = app

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return
        # Every non-API GET/HEAD (main.dart.js, canvaskit, assets, the SPA fallback index.html)
        # must revalidate: ETag/Last-Modified make that a cheap 304, and an upgraded backend
        # never runs against a stale cached build.
        revalidate = scope.get("method", "GET").upper() in REVALIDATE_METHODS and not _is_api_path(
            scope.get("path", "")
        )

        async def send_with_headers(message: Message) -> None:
            if message["type"] == "http.response.start":
                raw = list(message.get("headers", []))
                headers = MutableHeaders(raw=raw)
                for name, value in SECURITY_HEADERS.items():
                    headers[name] = value
                if revalidate:
                    headers["Cache-Control"] = "no-cache"
                message["headers"] = raw
            await send(message)

        await self.app(scope, receive, send_with_headers)
