from typing import Any, Optional

from fastapi import HTTPException


class AppError(Exception):
    def __init__(self, status: int, code: str, message: str, details: Any = None, headers: Optional[dict] = None):
        super().__init__(message)
        self.headers = headers
        self.status = status
        self.code = code
        self.message = message
        self.details = details


def bad_request(message: str, details: Any = None) -> AppError:
    return AppError(400, "BAD_REQUEST", message, details)


def unauthorized(message: str = "Authentication required") -> AppError:
    return AppError(401, "UNAUTHORIZED", message)


def forbidden(message: str = "Insufficient permissions") -> AppError:
    return AppError(403, "FORBIDDEN", message)


def not_found(entity: str) -> AppError:
    return AppError(404, "NOT_FOUND", f"{entity} not found")


def conflict(message: str) -> AppError:
    return AppError(409, "CONFLICT", message)


def unavailable(message: str) -> AppError:
    return AppError(503, "SERVICE_UNAVAILABLE", message)


class PayloadTooLarge(HTTPException):
    """Raised by the body-size guard; an HTTPException so FastAPI's body reader re-raises it untouched."""

    def __init__(self) -> None:
        super().__init__(413, "Request body too large")
