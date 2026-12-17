"""
ORM models. They map onto the tables created by migrations/ (the same PostgreSQL schema the Prisma version used).

Attribute names intentionally equal the column names (camelCase): a row serialises to exactly the JSON object
the Prisma client used to return, so the frontend contract does not change.
"""
import uuid
from datetime import datetime
from typing import Any, Optional

from sqlalchemy import (
    ARRAY, BigInteger, Boolean, Column, DateTime, FetchedValue, Float, ForeignKey, Integer, Table, Text,
)
from sqlalchemy import inspect as sa_inspect
from sqlalchemy.dialects.postgresql import ENUM, JSONB
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column

from app.db import utcnow

ROLES = ("ADMIN", "SOC_MANAGER", "ANALYST", "VIEWER")
SEVERITIES = ("INFO", "LOW", "MEDIUM", "HIGH", "CRITICAL")
ALERT_STATUSES = ("OPEN", "ACKNOWLEDGED", "RESOLVED", "FALSE_POSITIVE")
INCIDENT_STATUSES = ("OPEN", "INVESTIGATING", "CONTAINED", "RESOLVED", "CLOSED")
INDICATOR_TYPES = ("IP", "DOMAIN", "URL", "FILE_HASH", "EMAIL")

RoleT = ENUM(*ROLES, name="Role", create_type=False)
SeverityT = ENUM(*SEVERITIES, name="Severity", create_type=False)
AlertStatusT = ENUM(*ALERT_STATUSES, name="AlertStatus", create_type=False)
IncidentStatusT = ENUM(*INCIDENT_STATUSES, name="IncidentStatus", create_type=False)
IndicatorTypeT = ENUM(*INDICATOR_TYPES, name="IndicatorType", create_type=False)

TS = DateTime(timezone=False)  # TIMESTAMP(3)


def new_id() -> str:
    return str(uuid.uuid4())


class Base(DeclarativeBase):
    def to_dict(self) -> dict[str, Any]:
        """All columns in declaration order, like a Prisma model object (the `metadata` column keeps its name)."""
        return {a.columns[0].key: getattr(self, a.key) for a in sa_inspect(type(self)).column_attrs}


class User(Base):
    __tablename__ = "User"
    id: Mapped[str] = mapped_column(Text, primary_key=True, default=new_id)
    email: Mapped[str] = mapped_column(Text)
    name: Mapped[str] = mapped_column(Text)
    passwordHash: Mapped[str] = mapped_column(Text)
    role: Mapped[str] = mapped_column(RoleT, default="VIEWER")
    isActive: Mapped[bool] = mapped_column(Boolean, default=True)
    tokenVersion: Mapped[int] = mapped_column(Integer, default=0)
    failedLogins: Mapped[int] = mapped_column(Integer, default=0)
    lockedUntil: Mapped[Optional[datetime]] = mapped_column(TS, nullable=True)
    lastLoginAt: Mapped[Optional[datetime]] = mapped_column(TS, nullable=True)
    createdAt: Mapped[datetime] = mapped_column(TS, default=utcnow)
    updatedAt: Mapped[datetime] = mapped_column(TS, default=utcnow, onupdate=utcnow)


class RefreshToken(Base):
    __tablename__ = "RefreshToken"
    id: Mapped[str] = mapped_column(Text, primary_key=True, default=new_id)
    userId: Mapped[str] = mapped_column(Text, ForeignKey("User.id", ondelete="CASCADE"))
    familyId: Mapped[str] = mapped_column(Text)
    tokenHash: Mapped[str] = mapped_column(Text)
    expiresAt: Mapped[datetime] = mapped_column(TS)
    revokedAt: Mapped[Optional[datetime]] = mapped_column(TS, nullable=True)
    createdAt: Mapped[datetime] = mapped_column(TS, default=utcnow)


class LogSource(Base):
    __tablename__ = "LogSource"
    id: Mapped[str] = mapped_column(Text, primary_key=True, default=new_id)
    name: Mapped[str] = mapped_column(Text)
    type: Mapped[str] = mapped_column(Text)
    description: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    apiKeyHash: Mapped[str] = mapped_column(Text)
    keyPrefix: Mapped[str] = mapped_column(Text)
    isActive: Mapped[bool] = mapped_column(Boolean, default=True)
    lastSeenAt: Mapped[Optional[datetime]] = mapped_column(TS, nullable=True)
    createdAt: Mapped[datetime] = mapped_column(TS, default=utcnow)


class LogEvent(Base):
    __tablename__ = "LogEvent"
    id: Mapped[str] = mapped_column(Text, primary_key=True, default=new_id)
    sourceId: Mapped[Optional[str]] = mapped_column(Text, ForeignKey("LogSource.id", ondelete="SET NULL"), nullable=True)
    timestamp: Mapped[datetime] = mapped_column(TS)
    receivedAt: Mapped[datetime] = mapped_column(TS, default=utcnow)
    eventType: Mapped[str] = mapped_column(Text)
    severity: Mapped[str] = mapped_column(SeverityT, default="INFO")
    sourceIp: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    destinationIp: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    destinationPort: Mapped[Optional[int]] = mapped_column(Integer, nullable=True)
    username: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    hostname: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    action: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    outcome: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    message: Mapped[str] = mapped_column(Text)
    bytesOut: Mapped[Optional[int]] = mapped_column(BigInteger, nullable=True)
    metadata_: Mapped[Optional[dict]] = mapped_column("metadata", JSONB, nullable=True, key="metadata")


class Alert(Base):
    __tablename__ = "Alert"
    id: Mapped[str] = mapped_column(Text, primary_key=True, default=new_id)
    ruleId: Mapped[str] = mapped_column(Text)
    title: Mapped[str] = mapped_column(Text)
    description: Mapped[str] = mapped_column(Text)
    severity: Mapped[str] = mapped_column(SeverityT)
    status: Mapped[str] = mapped_column(AlertStatusT, default="OPEN")
    activeDedupKey: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    sourceIp: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    hostname: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    username: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    mitreTactic: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    mitreTechnique: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    assigneeId: Mapped[Optional[str]] = mapped_column(Text, ForeignKey("User.id", ondelete="SET NULL"), nullable=True)
    incidentId: Mapped[Optional[str]] = mapped_column(Text, ForeignKey("Incident.id", ondelete="SET NULL"), nullable=True)
    firstSeenAt: Mapped[datetime] = mapped_column(TS, default=utcnow)
    lastSeenAt: Mapped[datetime] = mapped_column(TS, default=utcnow)
    acknowledgedAt: Mapped[Optional[datetime]] = mapped_column(TS, nullable=True)
    resolvedAt: Mapped[Optional[datetime]] = mapped_column(TS, nullable=True)
    createdAt: Mapped[datetime] = mapped_column(TS, default=utcnow)
    updatedAt: Mapped[datetime] = mapped_column(TS, default=utcnow, onupdate=utcnow)


# Implicit many-to-many Alert <-> LogEvent table, exactly as Prisma created it (A = Alert.id, B = LogEvent.id).
AlertEvent = Table(
    "_AlertToLogEvent",
    Base.metadata,
    Column("A", Text, ForeignKey("Alert.id", ondelete="CASCADE"), primary_key=True),
    Column("B", Text, ForeignKey("LogEvent.id", ondelete="CASCADE"), primary_key=True),
)


class Incident(Base):
    __tablename__ = "Incident"
    id: Mapped[str] = mapped_column(Text, primary_key=True, default=new_id)
    number: Mapped[int] = mapped_column(Integer, server_default=FetchedValue())  # SERIAL, assigned by PostgreSQL
    title: Mapped[str] = mapped_column(Text)
    description: Mapped[str] = mapped_column(Text)
    severity: Mapped[str] = mapped_column(SeverityT)
    status: Mapped[str] = mapped_column(IncidentStatusT, default="OPEN")
    assigneeId: Mapped[Optional[str]] = mapped_column(Text, ForeignKey("User.id", ondelete="SET NULL"), nullable=True)
    createdById: Mapped[str] = mapped_column(Text, ForeignKey("User.id"))
    dueAt: Mapped[datetime] = mapped_column(TS)
    containedAt: Mapped[Optional[datetime]] = mapped_column(TS, nullable=True)
    resolvedAt: Mapped[Optional[datetime]] = mapped_column(TS, nullable=True)
    resolution: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    createdAt: Mapped[datetime] = mapped_column(TS, default=utcnow)
    updatedAt: Mapped[datetime] = mapped_column(TS, default=utcnow, onupdate=utcnow)


class IncidentEvent(Base):
    __tablename__ = "IncidentEvent"
    id: Mapped[str] = mapped_column(Text, primary_key=True, default=new_id)
    incidentId: Mapped[str] = mapped_column(Text, ForeignKey("Incident.id", ondelete="CASCADE"))
    authorId: Mapped[str] = mapped_column(Text, ForeignKey("User.id"))
    type: Mapped[str] = mapped_column(Text)
    message: Mapped[str] = mapped_column(Text)
    createdAt: Mapped[datetime] = mapped_column(TS, default=utcnow)


class Indicator(Base):
    __tablename__ = "Indicator"
    id: Mapped[str] = mapped_column(Text, primary_key=True, default=new_id)
    type: Mapped[str] = mapped_column(IndicatorTypeT)
    value: Mapped[str] = mapped_column(Text)
    severity: Mapped[str] = mapped_column(SeverityT, default="MEDIUM")
    confidence: Mapped[int] = mapped_column(Integer, default=50)
    source: Mapped[str] = mapped_column(Text, default="manual")
    description: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    tags: Mapped[list[str]] = mapped_column(ARRAY(Text), default=list)
    isActive: Mapped[bool] = mapped_column(Boolean, default=True)
    expiresAt: Mapped[Optional[datetime]] = mapped_column(TS, nullable=True)
    createdAt: Mapped[datetime] = mapped_column(TS, default=utcnow)
    updatedAt: Mapped[datetime] = mapped_column(TS, default=utcnow, onupdate=utcnow)


class IpReputation(Base):
    __tablename__ = "IpReputation"
    ip: Mapped[str] = mapped_column(Text, primary_key=True)
    score: Mapped[int] = mapped_column(Integer)
    verdict: Mapped[str] = mapped_column(Text)
    details: Mapped[dict] = mapped_column(JSONB)
    checkedAt: Mapped[datetime] = mapped_column(TS)


class IpGeolocation(Base):
    __tablename__ = "IpGeolocation"
    ip: Mapped[str] = mapped_column(Text, primary_key=True)
    latitude: Mapped[float] = mapped_column(Float)
    longitude: Mapped[float] = mapped_column(Float)
    countryCode: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    country: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    region: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    city: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    asn: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    org: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    timezone: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    provider: Mapped[str] = mapped_column(Text)
    checkedAt: Mapped[datetime] = mapped_column(TS)


class AiAnalysis(Base):
    __tablename__ = "AiAnalysis"
    id: Mapped[str] = mapped_column(Text, primary_key=True, default=new_id)
    alertId: Mapped[Optional[str]] = mapped_column(Text, ForeignKey("Alert.id", ondelete="CASCADE"), nullable=True)
    incidentId: Mapped[Optional[str]] = mapped_column(Text, ForeignKey("Incident.id", ondelete="CASCADE"), nullable=True)
    requestedById: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    model: Mapped[str] = mapped_column(Text)
    result: Mapped[dict] = mapped_column(JSONB)
    createdAt: Mapped[datetime] = mapped_column(TS, default=utcnow)


class AuditLog(Base):
    __tablename__ = "AuditLog"
    id: Mapped[str] = mapped_column(Text, primary_key=True, default=new_id)
    actorId: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    actorEmail: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    action: Mapped[str] = mapped_column(Text)
    entity: Mapped[str] = mapped_column(Text)
    entityId: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    ip: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    userAgent: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    requestId: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    metadata_: Mapped[Optional[dict]] = mapped_column("metadata", JSONB, nullable=True, key="metadata")
    createdAt: Mapped[datetime] = mapped_column(TS, default=utcnow)
