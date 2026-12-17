"""Structured JSON logging (one JSON object per line, like pino)."""
import json
import sys
import time
import traceback
from typing import Any

from app.config import settings

_LEVELS = {"debug": 20, "info": 30, "warn": 40, "error": 50, "fatal": 60}
_THRESHOLD = 100 if settings.LOG_LEVEL == "silent" else _LEVELS[settings.LOG_LEVEL]


def _emit(level: str, msg: str, ctx: dict[str, Any]) -> None:
    if _LEVELS[level] < _THRESHOLD:
        return
    record: dict[str, Any] = {"level": _LEVELS[level], "time": int(time.time() * 1000), "msg": msg}
    for key, value in ctx.items():
        if isinstance(value, BaseException):
            record[key] = {
                "type": type(value).__name__,
                "message": str(value),
                "stack": "".join(traceback.format_exception(value))[-4000:],
            }
        else:
            record[key] = value
    sys.stdout.write(json.dumps(record, default=str) + "\n")
    sys.stdout.flush()


class _Logger:
    def debug(self, msg: str, **ctx: Any) -> None: _emit("debug", msg, ctx)
    def info(self, msg: str, **ctx: Any) -> None: _emit("info", msg, ctx)
    def warn(self, msg: str, **ctx: Any) -> None: _emit("warn", msg, ctx)
    def error(self, msg: str, **ctx: Any) -> None: _emit("error", msg, ctx)
    def fatal(self, msg: str, **ctx: Any) -> None: _emit("fatal", msg, ctx)


logger = _Logger()
