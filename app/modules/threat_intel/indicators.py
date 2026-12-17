import re
from datetime import datetime
from typing import Annotated, Literal, Optional
from urllib.parse import urlparse

from pydantic import Field, ValidationInfo, field_validator
from sqlalchemy import or_, select

from app.common.ip import ip_version, normalize_ip
from app.common.schemas import ApiModel, BodyInt, DateCoerce, Severity, Trimmed, check_email
from app.db import SessionLocal, utcnow
from app.models import Indicator

IndicatorType = Literal["IP", "DOMAIN", "URL", "FILE_HASH", "EMAIL"]

_HOSTNAME = re.compile(
    r"^(?=.{1,253}\.?$)[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?(?:\.[a-zA-Z0-9](?:[-a-zA-Z0-9]{0,61}[a-zA-Z0-9])?)*\.?$"
)
_HASH = re.compile(r"^([a-f0-9]{32}|[a-f0-9]{40}|[a-f0-9]{64})$", re.I)


def _valid_url(v: str) -> bool:
    if re.search(r"\s", v):
        return False
    try:
        parsed = urlparse(v)
    except ValueError:
        return False
    return parsed.scheme.lower() in ("http", "https", "ftp") and bool(parsed.netloc)


def _valid_email(v: str) -> bool:
    try:
        check_email(v)
        return True
    except ValueError:
        return False


VALIDATORS = {
    "IP": lambda v: ip_version(v) != 0,
    "DOMAIN": lambda v: bool(_HOSTNAME.match(v)) and "." in v,
    "URL": _valid_url,
    "FILE_HASH": lambda v: bool(_HASH.match(v)),
    "EMAIL": _valid_email,
}


def normalize_value(type_: str, value: str) -> str:
    trimmed = value.strip()
    if type_ == "IP":
        return normalize_ip(trimmed)
    return trimmed if type_ == "URL" else trimmed.lower()


class IndicatorInput(ApiModel):
    type: IndicatorType
    value: Annotated[str, Trimmed, Field(min_length=3, max_length=2048)]
    severity: Severity = "MEDIUM"
    confidence: BodyInt = Field(50, ge=0, le=100)
    source: Annotated[str, Trimmed, Field(min_length=1, max_length=100)] = "manual"
    description: Optional[str] = Field(None, max_length=1000)
    tags: list[Annotated[str, Field(max_length=50)]] = Field(default_factory=list, max_length=20)
    expiresAt: Optional[DateCoerce] = None

    @field_validator("value")
    @classmethod
    def _check_value(cls, v: str, info: ValidationInfo) -> str:
        type_ = info.data.get("type")
        if type_ is None:
            return v
        if not VALIDATORS[type_](v):
            raise ValueError("value does not match the indicator type")
        return normalize_value(type_, v)


async def find_indicators(values: list[str]) -> list[Indicator]:
    """Active, unexpired indicators matching any of the given values."""
    if not values:
        return []
    async with SessionLocal() as session:
        result = await session.execute(
            select(Indicator).where(
                Indicator.value.in_(values),
                Indicator.isActive.is_(True),
                or_(Indicator.expiresAt.is_(None), Indicator.expiresAt > utcnow()),
            )
        )
        return list(result.scalars().all())
