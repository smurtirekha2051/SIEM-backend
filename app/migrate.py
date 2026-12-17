"""
`prisma migrate deploy` equivalent: applies the SQL files in migrations/ in order and records them in the same
`_prisma_migrations` table, with the same checksums. A database that was migrated by the Node.js version is
recognised as up to date; a fresh one gets the identical schema.

    python -m app.migrate
"""
import asyncio
import hashlib
import sys
import uuid
from pathlib import Path

import asyncpg

from app.config import settings
from app.db import raw_asyncpg_dsn

MIGRATIONS = Path(__file__).resolve().parent.parent / "migrations"

CREATE_TABLE = """
CREATE TABLE IF NOT EXISTS "_prisma_migrations" (
    id                      VARCHAR(36) PRIMARY KEY NOT NULL,
    checksum                VARCHAR(64) NOT NULL,
    finished_at             TIMESTAMPTZ,
    migration_name          VARCHAR(255) NOT NULL,
    logs                    TEXT,
    rolled_back_at          TIMESTAMPTZ,
    started_at              TIMESTAMPTZ NOT NULL DEFAULT now(),
    applied_steps_count     INTEGER NOT NULL DEFAULT 0
)"""


async def deploy() -> int:
    conn = await asyncpg.connect(raw_asyncpg_dsn(settings.DATABASE_URL))
    applied_now = 0
    try:
        await conn.execute("SELECT pg_advisory_lock(72707369)")  # same lock id Prisma uses
        await conn.execute(CREATE_TABLE)
        done = {r["migration_name"] for r in await conn.fetch(
            'SELECT migration_name FROM "_prisma_migrations" WHERE finished_at IS NOT NULL AND rolled_back_at IS NULL')}
        for folder in sorted(p for p in MIGRATIONS.iterdir() if p.is_dir()):
            if folder.name in done:
                continue
            sql = (folder / "migration.sql").read_text()
            migration_id = str(uuid.uuid4())
            print(f"Applying migration {folder.name}")
            await conn.execute(
                'INSERT INTO "_prisma_migrations" (id, checksum, migration_name) VALUES ($1, $2, $3)',
                migration_id, hashlib.sha256(sql.encode()).hexdigest(), folder.name)
            await conn.execute(sql)  # simple-query protocol: the whole script runs in one implicit transaction
            await conn.execute(
                'UPDATE "_prisma_migrations" SET finished_at = now(), applied_steps_count = 1 WHERE id = $1', migration_id)
            applied_now += 1
        print(f"{applied_now} migration(s) applied." if applied_now else "No pending migrations.")
    finally:
        await conn.execute("SELECT pg_advisory_unlock(72707369)")
        await conn.close()
    return applied_now


if __name__ == "__main__":
    try:
        asyncio.run(deploy())
    except Exception as err:  # noqa: BLE001
        print(f"Migration failed: {err}", file=sys.stderr)
        raise SystemExit(1)
