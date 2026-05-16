"""Tiny terminal helpers with no external dependencies."""
from __future__ import annotations

import os
import sys


COLORS = {
    "red": "\033[31m",
    "green": "\033[32m",
    "yellow": "\033[33m",
    "blue": "\033[34m",
    "cyan": "\033[36m",
    "bold": "\033[1m",
    "reset": "\033[0m",
}


def supports_color() -> bool:
    return sys.stdout.isatty() and os.environ.get("NO_COLOR") is None


def color(text: str, name: str) -> str:
    if not supports_color():
        return text
    return f"{COLORS.get(name, '')}{text}{COLORS['reset']}"


def severity_color(severity: str) -> str:
    return {
        "critical": "red",
        "high": "red",
        "medium": "yellow",
        "low": "blue",
        "info": "cyan",
    }.get(severity.lower(), "cyan")
