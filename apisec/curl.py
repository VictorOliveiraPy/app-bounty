"""Helpers for reproducible HTTP command snippets."""
from __future__ import annotations

import shlex
from typing import Optional


SENSITIVE_HEADER_NAMES = {"authorization", "cookie", "set-cookie", "x-api-key"}
SKIP_HEADER_NAMES = {"host", "connection", "content-length", "accept-encoding"}


def generate_curl_command(
    method: str,
    url: str,
    *,
    headers: Optional[dict[str, str]] = None,
    body: Optional[str] = None,
) -> str:
    """Generate a safe, copyable curl command for manual reproduction."""
    parts = ["curl", "-i", "-sS", "-X", method.upper(), shlex.quote(url)]
    for name, value in (headers or {}).items():
        lowered = name.lower()
        if lowered in SKIP_HEADER_NAMES:
            continue
        header_value = "<REDACTED>" if lowered in SENSITIVE_HEADER_NAMES else str(value)
        parts.extend(["-H", shlex.quote(f"{name}: {header_value}")])
    if body is not None:
        parts.extend(["--data-raw", shlex.quote(body)])
    return " ".join(parts)
