"""Single error envelope shared by the node and the uploader."""

from __future__ import annotations

from http import HTTPStatus

from fastapi import Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse
from starlette.exceptions import HTTPException as StarletteHTTPException

STATUS_CODES = {
    400: "invalid_request",
    404: "not_found",
    405: "method_not_allowed",
    408: "request_timeout",
    409: "conflict",
    413: "too_large",
    422: "invalid_request",
    500: "internal_error",
    502: "bad_gateway",
    503: "unavailable",
    504: "deadline_exceeded",
}


class ApiError(Exception):
    """Domain-level HTTP error with a stable machine-readable code."""

    def __init__(
        self,
        status: int,
        code: str | None = None,
        message: str | None = None,
        *,
        headers: dict[str, str] | None = None,
    ) -> None:
        self.status = status
        self.code = code or STATUS_CODES.get(status, "internal_error")
        self.message = message or HTTPStatus(status).phrase
        self.headers = headers or {}
        super().__init__(self.message)

    def response(self) -> JSONResponse:
        return JSONResponse(
            status_code=self.status,
            content={"error": {"code": self.code, "message": self.message}},
            headers=self.headers,
        )


def unavailable(retry_after: str = "1") -> ApiError:
    return ApiError(503, "unavailable", "capacity exhausted", headers={"Retry-After": retry_after})


async def api_error_handler(_: Request, exc: ApiError) -> JSONResponse:
    return exc.response()


async def validation_handler(_: Request, exc: RequestValidationError) -> JSONResponse:
    return ApiError(422, "invalid_request", "request validation failed").response()


async def http_exception_handler(_: Request, exc: StarletteHTTPException) -> JSONResponse:
    status = exc.status_code
    code = "method_not_allowed" if status == 405 else STATUS_CODES.get(status, "invalid_request")
    return ApiError(status, code, str(exc.detail), headers=exc.headers).response()


async def unexpected_handler(_: Request, exc: Exception) -> JSONResponse:
    # No tracebacks or local paths are exposed to clients.
    return ApiError(500, "internal_error", "internal server error").response()


def install_error_handlers(app) -> None:
    app.add_exception_handler(ApiError, api_error_handler)
    app.add_exception_handler(RequestValidationError, validation_handler)
    app.add_exception_handler(StarletteHTTPException, http_exception_handler)
    app.add_exception_handler(Exception, unexpected_handler)


def limiter(app, name: str, slots: int):
    """Return an asyncio semaphore bound to the currently running event loop.

    Tests create several TestClient/ASGI loops in one process; binding a semaphore
    to a foreign loop would break acquisition, so they are keyed by loop id.
    """
    import asyncio

    loop = asyncio.get_running_loop()
    key = (name, id(loop))
    store = app.state.limiters
    if key not in store:
        store[key] = asyncio.Semaphore(slots)
    return store[key]
