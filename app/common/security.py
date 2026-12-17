"""Hashing, tokens and password helpers. Token and hash formats are identical to the Node.js version, so existing
refresh tokens, API keys, password hashes and still-valid access tokens keep working after the switch."""
import asyncio
import hashlib
import secrets
import time
from typing import Any

import bcrypt
import jwt

from app.config import settings

ISSUER = "soc-command-center"
BCRYPT_COST = 12


def sha256(value: str) -> str:
    """For high-entropy secrets (refresh tokens, API keys) only; passwords use bcrypt."""
    return hashlib.sha256(value.encode()).hexdigest()


def random_token(num_bytes: int = 32) -> str:
    return secrets.token_urlsafe(num_bytes)  # base64url without padding, same as randomBytes().toString('base64url')


def _pw(password: str) -> bytes:
    return password.encode()[:72]  # bcrypt only reads 72 bytes; bcryptjs truncated silently, newer bcrypt raises


def _hash_sync(password: str) -> str:
    return bcrypt.hashpw(_pw(password), bcrypt.gensalt(rounds=BCRYPT_COST)).decode()


def _verify_sync(password: str, hashed: str) -> bool:
    try:
        return bcrypt.checkpw(_pw(password), hashed.encode())
    except ValueError:
        return False


# bcrypt at cost 12 takes ~250 ms of CPU: keep it off the event loop.
async def hash_password(password: str) -> str:
    return await asyncio.to_thread(_hash_sync, password)


async def verify_password(password: str, hashed: str) -> bool:
    return await asyncio.to_thread(_verify_sync, password, hashed)


# Compared against when the email is unknown, so response time does not reveal which accounts exist.
DUMMY_HASH = _hash_sync("not-a-real-password")


def sign_access_token(user_id: str, token_version: int) -> str:
    now = int(time.time())
    payload: dict[str, Any] = {
        "ver": token_version,
        "sub": user_id,
        "iss": ISSUER,
        "iat": now,
        "exp": now + settings.ACCESS_TOKEN_TTL_SECONDS,
    }
    return jwt.encode(payload, settings.JWT_SECRET, algorithm="HS256")


def verify_access_token(token: str) -> dict[str, Any]:
    return jwt.decode(
        token,
        settings.JWT_SECRET,
        algorithms=["HS256"],
        issuer=ISSUER,
        options={"require": ["exp", "sub"]},
    )
