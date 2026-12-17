"""Error normalisation: every failure leaves the API as {"error": {code, message, details?, requestId}}."""
from typing import Any

from fastapi import FastAPI, Request
from fastapi.exceptions import RequestValidationError
from sqlalchemy.exc import IntegrityError
from starlette.exceptions import HTTPException as StarletteHTTPException

from app.common.errors import AppError, PayloadTooLarge
from app.common.serialize import ApiJSONResponse
from app.logger import logger


def _sqlstate(exc: BaseException) -> Any:
    orig = getattr(exc, "orig", None)
    return getattr(orig, "sqlstate", None) or getattr(getattr(orig, "__cause__", None), "sqlstate", None)


def validation_details(exc: RequestValidationError) -> tuple[list[dict], bool]:
    details, malformed = [], False
    for err in exc.errors():
        loc = [str(p) for p in err.get("loc", ())][1:]  # drop "body" / "query" / "path"
        msg = str(err.get("msg", "Invalid value"))
        if err.get("type") == "json_invalid":
            malformed = True
        for prefix in ("Value error, ", "Assertion failed, "):
            msg = msg.removeprefix(prefix)
        details.append({"path": ".".join(loc), "message": msg})
    return details, malformed


def normalise(exc: BaseException, request: Request) -> AppError:
    if isinstance(exc, AppError):
        return exc
    if isinstance(exc, RequestValidationError):
        details, malformed = validation_details(exc)
        if malformed:
            return AppError(400, "INVALID_JSON", "Malformed JSON body")
        return AppError(400, "VALIDATION_ERROR", "Request validation failed", details)
    if isinstance(exc, PayloadTooLarge):
        return AppError(413, "PAYLOAD_TOO_LARGE", "Request body too large")
    if isinstance(exc, StarletteHTTPException):
        if exc.status_code in (404, 405):
            return AppError(404, "ROUTE_NOT_FOUND", f"No route for {request.method} {request.url.path}")
        return AppError(exc.status_code, "HTTP_ERROR", str(exc.detail))
    if isinstance(exc, IntegrityError):
        state = _sqlstate(exc)
        if state == "23505":
            return AppError(409, "CONFLICT", "A record with the same unique value exists")
        if state == "23503":
            return AppError(409, "CONFLICT", "Referenced record does not exist")
    return AppError(500, "INTERNAL_ERROR", "Internal server error")


def error_response(error: AppError, request: Request) -> ApiJSONResponse:
    body: dict[str, Any] = {"code": error.code, "message": error.message}
    if error.details is not None:
        body["details"] = error.details
    body["requestId"] = getattr(request.state, "request_id", None)
    return ApiJSONResponse({"error": body}, status_code=error.status, headers=error.headers)


async def handle(request: Request, exc: Exception) -> ApiJSONResponse:
    error = normalise(exc, request)
    if error.status >= 500:
        logger.error("Request failed", err=exc, requestId=getattr(request.state, "request_id", None))
    return error_response(error, request)


def register(app: FastAPI) -> None:
    for cls in (AppError, RequestValidationError, StarletteHTTPException, IntegrityError):
        app.add_exception_handler(cls, handle)
