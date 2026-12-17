"""Async SQLAlchemy engine/session factory plus the helpers shared by every service."""
from contextlib import asynccontextmanager
from datetime import datetime, timezone
from typing import AsyncIterator

from sqlalchemy import text
from sqlalchemy.engine import make_url
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine

from app.config import settings

# Query-string options that Prisma understands but the asyncpg driver does not.
_PRISMA_ONLY = {"schema", "connection_limit", "pool_timeout", "pgbouncer", "socket_timeout", "connect_timeout"}


def asyncpg_dsn(database_url: str) -> tuple[str, dict]:
    """Turn a Prisma-style postgresql:// URL into a SQLAlchemy+asyncpg URL and connect args."""
    url = make_url(database_url)
    query = dict(url.query)
    connect_args: dict = {}
    sslmode = query.pop("sslmode", None)
    if sslmode and sslmode not in ("disable", "allow", "prefer"):
        connect_args["ssl"] = "require" if sslmode in ("require", "no-verify") else True
    for key in list(query):
        if key in _PRISMA_ONLY:
            query.pop(key)
    url = url.set(drivername="postgresql+asyncpg", query=query)
    return url.render_as_string(hide_password=False), connect_args


def raw_asyncpg_dsn(database_url: str) -> str:
    """DSN for a plain asyncpg connection (migration runner)."""
    url = make_url(database_url)
    query = {k: v for k, v in url.query.items() if k not in _PRISMA_ONLY and k != "sslmode"}
    return url.set(drivername="postgresql", query=query).render_as_string(hide_password=False)


_dsn, _connect_args = asyncpg_dsn(settings.DATABASE_URL)
engine = create_async_engine(_dsn, pool_size=10, max_overflow=5, pool_pre_ping=True, connect_args=_connect_args)
SessionLocal = async_sessionmaker(engine, expire_on_commit=False, autoflush=False)


@asynccontextmanager
async def session_scope() -> AsyncIterator[AsyncSession]:
    """One transaction: commit on success, roll back on any error."""
    async with SessionLocal() as session:
        async with session.begin():
            yield session


async def ping() -> None:
    async with engine.connect() as conn:
        await conn.execute(text("SELECT 1"))


def utcnow() -> datetime:
    """Naive UTC, truncated to milliseconds: the columns are TIMESTAMP(3) without time zone, as written by Prisma."""
    now = datetime.now(timezone.utc).replace(tzinfo=None)
    return now.replace(microsecond=now.microsecond // 1000 * 1000)


def to_naive_utc(dt: datetime) -> datetime:
    return dt.astimezone(timezone.utc).replace(tzinfo=None) if dt.tzinfo else dt
