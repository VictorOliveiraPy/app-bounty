"""PII redaction utilities.

Used by the runner before writing response bodies to the JSONL log and by
the reporter before rendering markdown. Patterns are conservative —
extend `PATTERNS` if your target exposes other sensitive shapes (CC, SSN,
phone, addresses with country-specific formats).
"""
import re
from typing import Any

PATTERNS = [
    # E-mails
    (re.compile(r"[\w.+\-]+@[\w\-]+\.[\w.\-]+"), "[EMAIL_REDACTED]"),
    # Common credit card shapes (very rough — 13-19 digit groupings)
    (re.compile(r"\b(?:\d[ -]?){13,19}\b"), "[POSSIBLE_CC_REDACTED]"),
    # Bearer/API tokens in logs and copied curl commands
    (re.compile(r"(?i)\bBearer\s+[A-Za-z0-9._~+/=-]{12,}"), "Bearer [TOKEN_REDACTED]"),
    (re.compile(r"(?i)(api[_-]?key|x-api-key|authorization|access[_-]?token|refresh[_-]?token)"
                r"([\"'\s:=]+)[A-Za-z0-9._~+/=-]{8,}"),
     r"\1\2[SECRET_REDACTED]"),
    # GitHub/Slack/common long token-looking values. Conservative enough for logs.
    (re.compile(r"\b(gh[pousr]_[A-Za-z0-9_]{20,}|xox[baprs]-[A-Za-z0-9-]{20,})\b"),
     "[SECRET_REDACTED]"),
]

SENSITIVE_KEY_MARKERS = (
    "authorization",
    "access_token",
    "refresh_token",
    "token",
    "api_key",
    "apikey",
    "x-api-key",
    "secret",
    "password",
    "passwd",
    "cookie",
    "set-cookie",
    "session",
    "email",
    "phone",
    "address",
    "first_line",
    "second_line",
    "formatted_address",
)


def redact(s: str, max_len: int = 800) -> str:
    """Apply all patterns and truncate. Always returns a string."""
    if s is None:
        return ""
    if not isinstance(s, str):
        s = str(s)
    for rx, repl in PATTERNS:
        s = rx.sub(repl, s)
    if len(s) > max_len:
        s = s[:max_len] + f"... [+{len(s) - max_len} chars truncated]"
    return s


def redact_obj(value: Any, max_len: int = 800) -> Any:
    """Recursively redact common secret/PII fields from JSON-like objects."""
    if isinstance(value, dict):
        out = {}
        for key, item in value.items():
            key_s = str(key)
            key_l = key_s.lower().replace("-", "_")
            if any(marker in key_l for marker in SENSITIVE_KEY_MARKERS):
                out[key] = "[REDACTED]"
            else:
                out[key] = redact_obj(item, max_len)
        return out
    if isinstance(value, list):
        return [redact_obj(item, max_len) for item in value]
    if isinstance(value, tuple):
        return [redact_obj(item, max_len) for item in value]
    if isinstance(value, str):
        return redact(value, max_len)
    return value
