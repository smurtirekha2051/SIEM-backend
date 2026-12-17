from app.common.route import Module
from app.modules.system import service

module = Module("/system", "System")


@module.get("/health", permission="analytics:read",
            summary="Real-time platform health: database, API process, ingestion pipeline, detection engine, "
                    "log sources and integrations")
async def health():
    return await service.health()


@module.get("/history", permission="analytics:read",
            summary="Process and pipeline samples taken every 10 seconds (last hour, held in memory)")
async def history():
    return service.system_history()
