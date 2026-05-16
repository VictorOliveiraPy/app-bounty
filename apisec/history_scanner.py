"""Passive historical URL discovery through public archives."""
from __future__ import annotations

import asyncio
from dataclasses import asdict, dataclass
import re
from urllib.parse import quote, urlparse

import requests

from apisec.findings import (
    CATEGORY_CHAINING,
    CONFIDENCE_LOW,
    EXPLOITABILITY_CONDITIONAL,
    FINDING_TYPE_OBSERVATION,
    Finding,
    make_finding,
)


INTERESTING_PATH_RE = re.compile(
    r"(?i)(?:^|/)(?:\.env|\.git/config|backup|bak|old|admin|debug|dev|staging|"
    r"dump|db|database|config|secret|private|swagger|openapi|graphql|phpinfo)"
    r"(?:[./_-]|$)|\.(?:zip|tar|gz|sql|bak|old|7z|rar)(?:$|\?)"
)


@dataclass(frozen=True)
class HistoricalURL:
    """One URL returned by public historical URL data."""

    url: str
    timestamp: str = ""
    status_code: str = ""
    mime_type: str = ""
    interesting: bool = False

    def to_dict(self) -> dict:
        return asdict(self)


async def get_historical_urls(domain: str, *, limit: int = 100,
                              timeout: float = 10.0) -> tuple[list[HistoricalURL], list[str]]:
    """Fetch historical URLs from the Wayback CDX API without touching the target."""
    normalized = normalize_domain(domain)
    if not normalized:
        return [], ["Could not derive a domain for historical URL lookup."]
    url = (
        "https://web.archive.org/cdx/search/cdx"
        f"?url={quote(normalized)}/*&output=json&collapse=urlkey"
        "&fl=timestamp,original,statuscode,mimetype"
    )
    try:
        response = await asyncio.to_thread(
            requests.get,
            url,
            timeout=timeout,
            headers={"User-Agent": "apisec-history/0.2 (authorized passive review)"},
        )
        response.raise_for_status()
        rows = response.json()
    except Exception as exc:
        return [], [f"Wayback lookup failed: {exc.__class__.__name__}: {exc}"]
    if not isinstance(rows, list) or len(rows) <= 1:
        return [], ["Wayback returned no historical URLs."]

    out: list[HistoricalURL] = []
    seen: set[str] = set()
    for row in rows[1:]:
        if not isinstance(row, list) or len(row) < 2:
            continue
        timestamp = str(row[0] or "")
        original = str(row[1] or "")
        status_code = str(row[2] or "") if len(row) > 2 else ""
        mime_type = str(row[3] or "") if len(row) > 3 else ""
        if not original or original in seen:
            continue
        seen.add(original)
        out.append(HistoricalURL(
            url=original,
            timestamp=timestamp,
            status_code=status_code,
            mime_type=mime_type,
            interesting=bool(INTERESTING_PATH_RE.search(urlparse(original).path)),
        ))
        if len(out) >= limit:
            break
    notes = [f"Wayback returned {len(out)} historical URL(s) for {normalized}."]
    return out, notes


def findings_from_history(history: list[HistoricalURL]) -> list[Finding]:
    """Create conservative observations for interesting historical URLs."""
    interesting = [item for item in history if item.interesting]
    if not interesting:
        return []
    evidence = "; ".join(item.url for item in interesting[:10])
    return [make_finding(
        check="history",
        severity="info",
        title="Interesting historical URLs found in public archives",
        evidence=evidence,
        recommendation="Manually verify whether these paths still exist and are in scope before reporting anything.",
        category=CATEGORY_CHAINING,
        confidence=CONFIDENCE_LOW,
        confidence_score=0.35,
        exploitability=EXPLOITABILITY_CONDITIONAL,
        finding_type=FINDING_TYPE_OBSERVATION,
        false_positive_notes="Historical URLs may no longer exist and are not vulnerabilities by themselves.",
        metadata={"interesting_urls": [item.to_dict() for item in interesting[:50]]},
    )]


def normalize_domain(value: str) -> str:
    """Normalize a target URL or host into a domain for archive lookup."""
    raw = str(value or "").strip()
    if not raw:
        return ""
    parsed = urlparse(raw if "://" in raw else f"https://{raw}")
    host = (parsed.hostname or raw).lower().strip(".")
    if host.startswith("www."):
        host = host[4:]
    return host
