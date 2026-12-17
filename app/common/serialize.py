"""JSON output that matches what Express + Prisma produced: ISO-8601 dates with milliseconds and a Z suffix,
BigInt/Decimal as plain numbers, integral floats without a trailing .0."""
import json
import math
import uuid
from datetime import date, datetime, timezone
from decimal import Decimal
from typing import Any

from fastapi import Response
from fastapi.responses import JSONResponse

from app.models import Base


def iso(dt: datetime) -> str:
    if dt.tzinfo is not None:
        dt = dt.astimezone(timezone.utc).replace(tzinfo=None)
    return f"{dt:%Y-%m-%dT%H:%M:%S}.{dt.microsecond // 1000:03d}Z"


def jsonable(value: Any) -> Any:
    if value is None or isinstance(value, (str, bool)):
        return value
    if isinstance(value, int):
        return value
    if isinstance(value, float):
        if math.isnan(value) or math.isinf(value):
            return None  # JSON.stringify turns these into null
        return int(value) if value.is_integer() and abs(value) < 1e15 else value
    if isinstance(value, Decimal):
        return jsonable(int(value) if value == value.to_integral_value() else float(value))
    if isinstance(value, datetime):
        return iso(value)
    if isinstance(value, date):
        return value.isoformat()
    if isinstance(value, dict):
        return {str(k): jsonable(v) for k, v in value.items()}
    if isinstance(value, (list, tuple, set)):
        return [jsonable(v) for v in value]
    if isinstance(value, uuid.UUID):
        return str(value)
    if isinstance(value, Base):
        return jsonable(value.to_dict())
    if isinstance(value, (bytes, bytearray)):
        return value.decode(errors="replace")
    raise TypeError(f"Cannot serialise {type(value).__name__}")


def dumps(value: Any) -> str:
    return json.dumps(jsonable(value), ensure_ascii=False, separators=(",", ":"))


class ApiJSONResponse(JSONResponse):
    def render(self, content: Any) -> bytes:
        return dumps(content).encode()


def no_content() -> Response:
    return Response(status_code=204)


# Embedding a user without credentials or security state.
USER_SUMMARY_FIELDS = ("id", "name", "email", "role")


def user_summary(user: Any) -> Any:
    if user is None:
        return None
    return {k: getattr(user, k) for k in USER_SUMMARY_FIELDS}
