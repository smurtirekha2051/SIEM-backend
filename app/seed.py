"""Creates the first administrator. Safe to run repeatedly; never changes an existing account.

    python -m app.seed
"""
import asyncio
import os
import sys

from pydantic import BaseModel, ValidationError
from sqlalchemy import select

from app.common.schemas import Email
from app.common.security import hash_password
from app.db import engine, session_scope
from app.models import User
from app.modules.auth.password import StrongPassword


class SeedEnv(BaseModel):
    ADMIN_EMAIL: Email
    ADMIN_PASSWORD: StrongPassword


async def main() -> None:
    try:
        await _seed()
    finally:
        await engine.dispose()


async def _seed() -> None:
    async with session_scope() as session:
        if (await session.execute(select(User.id).where(User.role == "ADMIN").limit(1))).first():
            print("An administrator already exists; nothing to do.")
            return
        try:
            env = SeedEnv.model_validate({k: os.environ.get(k, "") for k in ("ADMIN_EMAIL", "ADMIN_PASSWORD")})
        except ValidationError as err:
            problems = "; ".join(f"{e['loc'][0]}: {e['msg'].removeprefix('Value error, ')}" for e in err.errors())
            raise RuntimeError(f"Set ADMIN_EMAIL and a strong ADMIN_PASSWORD: {problems}") from None
        session.add(User(email=env.ADMIN_EMAIL, name="Administrator", role="ADMIN",
                         passwordHash=await hash_password(env.ADMIN_PASSWORD)))
    print(f"Administrator {env.ADMIN_EMAIL} created.")


if __name__ == "__main__":
    try:
        asyncio.run(main())
    except Exception as err:  # noqa: BLE001
        print(err, file=sys.stderr)
        sys.exit(1)
