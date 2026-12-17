"""Socket.IO server. Same wire contract as the Node.js version: handshake `auth: { token }`, rooms per permission,
the same event names, `stats:live` every 5 s, and disconnect when the access token expires."""
import asyncio
import time
from typing import Any, Awaitable, Callable, Optional

import socketio

from app.common.auth import AuthUser, authenticate_token
from app.common.permissions import can
from app.common.serialize import jsonable
from app.config import settings
from app.logger import logger

# Event name -> permission needed to receive it.
CHANNELS: dict[str, str] = {
    "logs:ingested": "logs:read",
    "alert:new": "alerts:read",
    "alert:updated": "alerts:read",
    "incident:new": "incidents:read",
    "incident:updated": "incidents:read",
    "ai:analysis": "alerts:read",
    "stats:live": "analytics:read",
    "system:sample": "analytics:read",
}

sio = socketio.AsyncServer(
    async_mode="asgi",
    cors_allowed_origins=settings.cors_origins,
    max_http_buffer_size=10_000,
    logger=False,
    engineio_logger=False,
)

_expiry: dict[str, asyncio.Task] = {}
_stats_task: Optional[asyncio.Task] = None
_clients = 0


async def _expire(sid: str, delay: float) -> None:
    await asyncio.sleep(max(0.0, delay))
    await sio.disconnect(sid)


@sio.event
async def connect(sid: str, environ: dict, auth: Any = None) -> None:
    global _clients
    try:
        token = auth.get("token") if isinstance(auth, dict) else None
        if not isinstance(token, str):
            raise ValueError("missing token")
        user = await authenticate_token(token)
    except Exception:  # noqa: BLE001 - any failure is "Unauthorized", nothing more is revealed
        raise socketio.exceptions.ConnectionRefusedError("Unauthorized") from None
    await sio.enter_room(sid, f"user:{user.id}")
    for permission in set(CHANNELS.values()):
        if can(user.role, permission):
            await sio.enter_room(sid, f"perm:{permission}")
    # The socket must not outlive its access token; clients reconnect with a fresh one.
    _expiry[sid] = asyncio.get_running_loop().create_task(_expire(sid, user.expires_at - time.time()))
    _clients += 1


@sio.event
async def disconnect(sid: str, *_: Any) -> None:
    global _clients
    task = _expiry.pop(sid, None)
    if task is not None:
        task.cancel()
        _clients = max(0, _clients - 1)


async def emit(event: str, payload: Any) -> None:
    """Fire-and-forget broadcast to everyone allowed to see this event type."""
    try:
        await sio.emit(event, jsonable(payload), room=f"perm:{CHANNELS[event]}")
    except Exception as err:  # noqa: BLE001
        logger.warn("Socket emit failed", err=err, event=event)


def connected_clients() -> int:
    """Number of authenticated websocket clients currently connected."""
    return _clients


async def disconnect_user(user_id: str) -> None:
    try:
        participants = list(sio.manager.get_participants("/", f"user:{user_id}"))
    except Exception:  # noqa: BLE001
        return
    for sid, _eio in participants:
        await sio.disconnect(sid)


def init_socket(live_stats: Callable[[], Awaitable[Any]]) -> None:
    global _stats_task

    async def loop() -> None:
        while True:
            await asyncio.sleep(5)
            if not _clients:
                continue
            try:
                await emit("stats:live", await live_stats())
            except Exception as err:  # noqa: BLE001
                logger.warn("Live stats failed", err=err)

    _stats_task = asyncio.get_running_loop().create_task(loop())


async def close_socket() -> None:
    if _stats_task:
        _stats_task.cancel()
    for task in list(_expiry.values()):
        task.cancel()
    for sid in list(_expiry):
        try:
            await sio.disconnect(sid)
        except Exception:  # noqa: BLE001
            pass
