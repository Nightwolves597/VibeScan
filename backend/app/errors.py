"""Error envelope: every API error is {"error": {"code", "message", "hint"}}."""

import logging

from fastapi import FastAPI, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse
from starlette.exceptions import HTTPException as StarletteHTTPException

logger = logging.getLogger("vibescan.errors")

HTTP_STATUS_CODES: dict[int, str] = {
    404: "not_found",
    405: "method_not_allowed",
    413: "upload_too_large",
}


UPLOAD_TOO_LARGE_MESSAGE = "The upload is larger than the limit."
UPLOAD_TOO_LARGE_HINT = (
    "Zip only the project source (skip node_modules, .venv, build output) and try again; "
    "the limit is about 200 MB."
)


class ApiError(Exception):
    def __init__(self, status: int, code: str, message: str, hint: str = "") -> None:
        super().__init__(message)
        self.status = status
        self.code = code
        self.message = message
        self.hint = hint


def error_response(
    status: int,
    code: str,
    message: str,
    hint: str = "",
    headers: dict[str, str] | None = None,
) -> JSONResponse:
    body = {"error": {"code": code, "message": message, "hint": hint}}
    return JSONResponse(status_code=status, content=body, headers=headers)


def install_error_handlers(app: FastAPI) -> None:
    @app.exception_handler(ApiError)
    async def _api_error(_: Request, exc: ApiError) -> JSONResponse:
        return error_response(exc.status, exc.code, exc.message, exc.hint)

    @app.exception_handler(RequestValidationError)
    async def _validation(_: Request, exc: RequestValidationError) -> JSONResponse:
        details = "; ".join(
            f"{'.'.join(str(part) for part in err.get('loc', ()))}: {err.get('msg', '')}"
            for err in exc.errors()
        )
        return error_response(422, "validation_error", "Request validation failed", details)

    @app.exception_handler(StarletteHTTPException)
    async def _http(_: Request, exc: StarletteHTTPException) -> JSONResponse:
        code = HTTP_STATUS_CODES.get(exc.status_code, "http_error")
        message = exc.detail if isinstance(exc.detail, str) else "HTTP error"
        hint = UPLOAD_TOO_LARGE_HINT if exc.status_code == 413 else ""
        return error_response(exc.status_code, code, message, hint, headers=exc.headers)

    @app.exception_handler(Exception)
    async def _unhandled(request: Request, exc: Exception) -> JSONResponse:
        # Starlette runs this handler in ServerErrorMiddleware, outside the user middleware, so
        # SecurityHeadersMiddleware never sees a 500: attach the headers here.
        from app.security import SECURITY_HEADERS  # lazy: security.py imports this module

        logger.exception("Unhandled error on %s %s", request.method, request.url.path)
        return error_response(
            500,
            "internal_error",
            "Something went wrong inside VibeScan",
            "Look at the terminal window running the backend for details, then try again",
            headers=SECURITY_HEADERS,
        )
