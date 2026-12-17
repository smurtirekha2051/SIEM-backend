import re
from datetime import datetime
from typing import Any

_SENSITIVE_KEY = re.compile(r"pass(word|wd)?|secret|token|authorization|cookie|api[-_]?key|private[-_]?key|credential", re.I)

# Best effort only: free-text secrets in unusual formats will not be caught.
_PATTERNS: list[tuple[re.Pattern, str]] = [
    (re.compile(r"\b(bearer|basic)\s+[a-z0-9._~+/=-]{8,}", re.I), r"\1 [REDACTED]"),
    (re.compile(r"\b(password|passwd|pwd|secret|token|api[-_]?key)(\s{0,3}[=:]\s{0,3})[^\s&;,\"']+", re.I), r"\1\2[REDACTED]"),
    (re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{4,}\.[A-Za-z0-9_-]{4,}"), "[REDACTED_JWT]"),
    (re.compile(r"\bAKIA[0-9A-Z]{16}\b"), "[REDACTED_AWS_KEY]"),
]


def redact(value: Any) -> Any:
    if isinstance(value, str):
        for pattern, replacement in _PATTERNS:
            value = pattern.sub(replacement, value)
        return value
    if isinstance(value, list):
        return [redact(v) for v in value]
    if isinstance(value, dict):
        return {k: "[REDACTED]" if _SENSITIVE_KEY.search(str(k)) else redact(v) for k, v in value.items()}
    return value
