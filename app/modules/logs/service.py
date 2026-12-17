import time
from datetime import datetime
from typing import Annotated, Any, Literal, Optional

from pydantic import AfterValidator, Field, field_validator
from sqlalchemy import update

from app.common.schemas import (
    MAX_SAFE_INTEGER, ApiModel, BodyInt, DateCoerce, NormalizedIp, Severity,
)
from app.common.serialize import dumps
from app.db import session_scope, utcnow
from app.logger import logger
from app.models import LogEvent, LogSource
from app.modules.alerts.service import raise_alerts
from app.modules.detection.engine import detect
from app.modules.system.metrics import record_detection, record_ingest
from app.realtime.socket import emit

EVENT_TYPES = (
    "authentication", "network_connection", "firewall", "web_request", "dns", "process",
    "malware_detected", "privilege_escalation", "data_transfer", "other",
)
EventType = Literal[EVENT_TYPES]  # type: ignore[valid-type]


def _not_future(d: datetime) -> datetime:
    if (d - utcnow()).total_seconds() >= 300:
        raise ValueError("timestamp is in the future")
    return d


class LogInput(ApiModel):
    timestamp: Optional[Annotated[DateCoerce, AfterValidator(_not_future)]] = None
    eventType: EventType
    severity: Severity = "INFO"
    sourceIp: Optional[NormalizedIp] = None
    destinationIp: Optional[NormalizedIp] = None
    destinationPort: Optional[BodyInt] = Field(None, ge=0, le=65535)
    username: Optional[str] = Field(None, max_length=256)
    hostname: Optional[Annotated[str, Field(max_length=256), AfterValidator(str.lower)]] = None
    action: Optional[str] = Field(None, max_length=100)
    outcome: Optional[Literal["success", "failure", "blocked", "unknown"]] = None
    message: str = Field(min_length=1, max_length=4000)
    bytesOut: Optional[BodyInt] = Field(None, ge=0, le=MAX_SAFE_INTEGER)
    metadata: Optional[dict[Annotated[str, Field(max_length=100)], Any]] = None

    @field_validator("metadata")
    @classmethod
    def _metadata_size(cls, v):
        if v is not None and len(dumps(v)) > 8000:
            raise ValueError("metadata exceeds 8 KB")
        return v


class IngestBody(ApiModel):
    events: list[LogInput] = Field(min_length=1, max_length=500)


async def ingest(events: list[LogInput], source_id: Optional[str] = None) -> dict:
    batch_start = time.perf_counter()
    async with session_scope() as session:
        created = [
            LogEvent(
                sourceId=source_id, timestamp=e.timestamp or utcnow(), eventType=e.eventType, severity=e.severity,
                sourceIp=e.sourceIp, destinationIp=e.destinationIp, destinationPort=e.destinationPort,
                username=e.username, hostname=e.hostname, action=e.action, outcome=e.outcome, message=e.message,
                bytesOut=e.bytesOut, metadata_=e.metadata,
            )
            for e in events
        ]
        session.add_all(created)
        await session.flush()
        if source_id:
            await session.execute(update(LogSource).where(LogSource.id == source_id).values(lastSeenAt=utcnow()))

    sample_fields = ("id", "sourceId", "timestamp", "receivedAt", "eventType", "severity", "sourceIp", "destinationIp",
                     "destinationPort", "username", "hostname", "action", "outcome", "message")
    await emit("logs:ingested", {
        "count": len(created),
        "sourceId": source_id,
        "sample": [{k: getattr(e, k) for k in sample_fields} for e in created[:20]],
    })

    # Events are already stored: a detection fault is reported, not turned into a retry that duplicates them.
    detect_start = time.perf_counter()
    try:
        alert_ids = await raise_alerts(await detect(created))
        record_detection((time.perf_counter() - detect_start) * 1000, len(alert_ids))
        record_ingest(len(created), (time.perf_counter() - batch_start) * 1000, True)
        return {"accepted": len(created), "detection": "completed", "alertIds": alert_ids}
    except Exception as err:  # noqa: BLE001
        logger.error("Detection failed", err=err)
        record_detection((time.perf_counter() - detect_start) * 1000, 0, err)
        record_ingest(len(created), (time.perf_counter() - batch_start) * 1000, True)
        return {"accepted": len(created), "detection": "failed", "alertIds": []}
