"""Validation building blocks (the Zod schemas of the Node.js version) and pagination helpers."""
import ipaddress
import math
import re
from datetime import datetime, timezone
from typing import Annotated, Any, Literal, Optional

from dateutil import parser as dateparser
from pydantic import AfterValidator, BaseModel, BeforeValidator, ConfigDict, Field, StrictBool, StrictInt

from app.common.ip import normalize_ip
from app.db import to_naive_utc

Severity = Literal["INFO", "LOW", "MEDIUM", "HIGH", "CRITICAL"]


class ApiModel(BaseModel):
    """Unknown keys are ignored (as Zod object schemas do); populate_by_name lets `from_` accept `from`."""
    model_config = ConfigDict(extra="ignore", populate_by_name=True)


# ---- strings --------------------------------------------------------------------------------------------
def _strip(v: Any) -> Any:
    return v.strip() if isinstance(v, str) else v


Trimmed = BeforeValidator(_strip)

_UUID = re.compile(
    r"^([0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}"
    r"|00000000-0000-0000-0000-000000000000|ffffffff-ffff-ffff-ffff-ffffffffffff)$",
    re.I,
)


def _uuid(v: str) -> str:
    if not _UUID.match(v):
        raise ValueError("Invalid UUID")
    return v


Uuid = Annotated[str, AfterValidator(_uuid)]

EMAIL_RE = re.compile(r"^(?!\.)(?!.*\.\.)([A-Za-z0-9_'+\-.]*)[A-Za-z0-9_+\-]@([A-Za-z0-9][A-Za-z0-9\-]*\.)+[A-Za-z]{2,}$")


def check_email(v: str) -> str:
    if not EMAIL_RE.match(v):
        raise ValueError("Invalid email address")
    return v


# z.email().max(254).toLowerCase()
Email = Annotated[str, Field(max_length=254), AfterValidator(check_email), AfterValidator(str.lower)]


def check_ip(v: str) -> str:
    if "%" in v:
        raise ValueError("Invalid IP address")
    try:
        ipaddress.ip_address(v)
    except ValueError:
        raise ValueError("Invalid IP address") from None
    return v


IpAddress = Annotated[str, AfterValidator(check_ip)]
NormalizedIp = Annotated[str, AfterValidator(check_ip), AfterValidator(normalize_ip)]


# ---- dates ----------------------------------------------------------------------------------------------
def parse_date(v: Any) -> datetime:
    """z.coerce.date(): ISO strings or epoch milliseconds. Result is naive UTC at millisecond precision."""
    if isinstance(v, datetime):
        dt = v
    elif isinstance(v, bool):
        raise ValueError("Invalid date")
    elif isinstance(v, (int, float)):
        try:
            dt = datetime.fromtimestamp(v / 1000, tz=timezone.utc)
        except (OverflowError, OSError, ValueError):
            raise ValueError("Invalid date") from None
    elif isinstance(v, str):
        s = v.strip()
        try:
            dt = datetime.fromisoformat(s[:-1] + "+00:00" if s[-1:] in "Zz" and s else s)
        except ValueError:
            try:
                dt = dateparser.parse(s)
            except (ValueError, OverflowError):
                raise ValueError("Invalid date") from None
    else:
        raise ValueError("Invalid date")
    dt = to_naive_utc(dt)
    return dt.replace(microsecond=dt.microsecond // 1000 * 1000)


DateCoerce = Annotated[datetime, BeforeValidator(parse_date)]


# ---- numbers --------------------------------------------------------------------------------------------
# JSON bodies: a numeric string is not a number (z.number()), so bodies use strict ints/bools.
BodyInt = StrictInt
BodyBool = StrictBool

MAX_SAFE_INTEGER = 9_007_199_254_740_991


# ---- pagination -----------------------------------------------------------------------------------------
class Pagination(ApiModel):
    page: int = Field(1, ge=1, le=10_000)
    pageSize: int = Field(25, ge=1, le=200)

    @property
    def offset(self) -> int:
        return (self.page - 1) * self.pageSize


class Window(ApiModel):
    hours: int = Field(24, ge=1, le=2160)


def page_out(data: list, total: int, q: Pagination) -> dict:
    return {
        "data": data,
        "meta": {"page": q.page, "pageSize": q.pageSize, "total": total, "totalPages": math.ceil(total / q.pageSize)},
    }


def provided(model: BaseModel) -> dict:
    """Only the fields the client actually sent (an explicit null is kept), in schema order."""
    return {k: getattr(model, k) for k in type(model).model_fields if k in model.model_fields_set}
