from typing import Any, Optional

from fastapi import Request

from app.common.request import client_ip
from app.common.serialize import jsonable
from app.db import session_scope
from app.logger import logger
from app.models import AuditLog


def _field(actor: Any, name: str) -> Optional[str]:
    if actor is None:
        return None
    return actor.get(name) if isinstance(actor, dict) else getattr(actor, name, None)


async def audit(
    request: Request,
    *,
    action: str,
    entity: str,
    entity_id: Optional[str] = None,
    metadata: Any = None,
    actor: Any = None,  # for events with no authenticated user, such as a failed login: {"id"?, "email"?}
) -> None:
    """Never raises: a failed audit write is logged loudly but does not undo completed work."""
    user = getattr(request.state, "user", None)
    try:
        actor_id = _field(actor, "id")
        actor_email = _field(actor, "email")
        async with session_scope() as session:
            session.add(AuditLog(
                actorId=actor_id if actor_id is not None else getattr(user, "id", None),
                actorEmail=actor_email if actor_email is not None else getattr(user, "email", None),
                action=action,
                entity=entity,
                entityId=entity_id,
                ip=client_ip(request),
                userAgent=(request.headers.get("user-agent") or None) and request.headers["user-agent"][:300],
                requestId=str(getattr(request.state, "request_id", "")),
                metadata_=jsonable(metadata) if metadata is not None else None,
            ))
    except Exception as err:  # noqa: BLE001
        logger.error("AUDIT WRITE FAILED", err=err, entry={"action": action, "entity": entity})
