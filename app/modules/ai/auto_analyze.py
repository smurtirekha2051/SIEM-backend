import asyncio

from app.config import settings
from app.logger import logger

_queue: list[str] = []
_running = False


async def _drain() -> None:
    global _running
    if _running:
        return
    _running = True
    try:
        from app.modules.ai.service import analyse_alert

        while _queue:
            alert_id = _queue.pop(0)
            try:
                await analyse_alert(alert_id)
            except Exception as err:  # noqa: BLE001
                logger.warn("Automatic analysis failed", err=err, alertId=alert_id)
    finally:
        _running = False


_tasks: set[asyncio.Task] = set()


def queue_auto_analysis(alert_id: str) -> None:
    """In-process and bounded: an alert storm cannot run up unlimited AI calls."""
    if not settings.ai_auto_analyze or not settings.GEMINI_API_KEY:
        return
    if len(_queue) >= 25:
        return logger.warn("AI queue full; analyse this alert manually", alertId=alert_id)
    _queue.append(alert_id)
    task = asyncio.get_running_loop().create_task(_drain())
    _tasks.add(task)
    task.add_done_callback(_tasks.discard)
