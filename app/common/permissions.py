from typing import Literal

Permission = Literal[
    "logs:read", "alerts:read", "incidents:read", "intel:read", "analytics:read", "assets:read",
    "logs:write", "alerts:write", "incidents:write", "intel:write", "ip:check", "ai:analyze", "reports:read",
    "incidents:close", "intel:delete", "sources:read", "audit:read", "users:read",
    "users:write", "sources:write",
]

_viewer = ["logs:read", "alerts:read", "incidents:read", "intel:read", "analytics:read", "assets:read"]
_analyst = [*_viewer, "logs:write", "alerts:write", "incidents:write", "intel:write", "ip:check", "ai:analyze", "reports:read"]
_manager = [*_analyst, "incidents:close", "intel:delete", "sources:read", "audit:read", "users:read"]
_admin = [*_manager, "users:write", "sources:write"]

role_permissions: dict[str, list[str]] = {
    "VIEWER": _viewer,
    "ANALYST": _analyst,
    "SOC_MANAGER": _manager,
    "ADMIN": _admin,
}


def can(role: str, permission: str) -> bool:
    return permission in role_permissions.get(role, [])
