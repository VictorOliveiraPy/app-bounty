"""Passive parameter discovery from already-fetched HTML, URLs, and JavaScript."""
from __future__ import annotations

from dataclasses import asdict, dataclass
from html.parser import HTMLParser
import re
from urllib.parse import parse_qsl, urlparse

from apisec.curl import generate_curl_command
from apisec.findings import (
    CATEGORY_CHAINING,
    CATEGORY_INFORMATIONAL,
    CONFIDENCE_LOW,
    CONFIDENCE_MEDIUM,
    EXPLOITABILITY_CONDITIONAL,
    EXPLOITABILITY_NONE,
    FINDING_TYPE_INFO,
    FINDING_TYPE_OBSERVATION,
    Finding,
    make_finding,
)


PATTERNS: dict[str, list[str]] = {
    "id_fields": [
        r"(?i)\b(?:user|account|shop|product|order|receipt|invoice|listing|file)?_?id\b",
        r"(?i)\b(?:userId|accountId|shopId|productId|orderId|receiptId|invoiceId|listingId)\b",
    ],
    "file_fields": [
        r"(?i)\b(?:file|path|filename|filepath|template|download|attachment)\b",
    ],
    "redirect_fields": [
        r"(?i)\b(?:redirect|redirect_uri|redirect_url|return|return_url|next|callback|continue|url)\b",
    ],
    "debug_fields": [
        r"(?i)\b(?:debug|test|dev|preview|staging|trace|verbose|localhost)\b",
    ],
    "auth_fields": [
        r"(?i)\b(?:token|jwt|session|csrf|xsrf|api[_-]?key|secret)\b",
    ],
}

PARAM_NAME_RE = re.compile(
    r"(?i)\b([a-z][a-z0-9_:-]{1,48})\b(?=\s*[:=]|\s*,|\s*\)|\s*\}|\s*\])"
)
JS_STRING_RE = re.compile(r"['\"]([a-zA-Z][a-zA-Z0-9_:-]{1,48})['\"]")


@dataclass(frozen=True)
class ParamHint:
    """One passive parameter hint discovered from content already retrieved."""

    name: str
    category: str
    source: str
    context: str

    def to_dict(self) -> dict:
        return asdict(self)


class ParamDiscovery:
    """Discover parameter names via contextual hints without brute forcing."""

    def extract_from_js(self, js_content: str, *, source: str) -> list[ParamHint]:
        """Extract likely parameter names from JavaScript strings and object keys."""
        names: set[str] = set()
        for match in JS_STRING_RE.finditer(js_content):
            names.add(match.group(1))
        for match in PARAM_NAME_RE.finditer(js_content):
            names.add(match.group(1))
        return _dedupe_hints(
            hint for name in names
            for hint in [_hint_for_name(name, source=source, context="javascript")]
            if hint is not None
        )

    def extract_from_html(self, html: str, *, source: str) -> list[ParamHint]:
        """Extract likely parameter names from hidden inputs, meta tags, and data attributes."""
        parser = _HintHtmlParser(source)
        try:
            parser.feed(html[:300_000])
        except Exception:
            return []
        return _dedupe_hints(parser.hints)

    def extract_from_url(self, url: str) -> list[ParamHint]:
        """Extract query-string parameter hints from a discovered URL."""
        parsed = urlparse(url)
        hints: list[ParamHint] = []
        for name, _value in parse_qsl(parsed.query, keep_blank_values=True):
            hint = _hint_for_name(name, source=url, context="query")
            if hint is not None:
                hints.append(hint)
        return _dedupe_hints(hints)


def findings_from_hints(hints: list[ParamHint]) -> list[Finding]:
    """Convert passive parameter hints into conservative observations."""
    grouped: dict[str, list[ParamHint]] = {}
    for hint in hints:
        grouped.setdefault(hint.category, []).append(hint)

    findings: list[Finding] = []
    for category, items in sorted(grouped.items()):
        unique_names = sorted({item.name for item in items})
        examples = items[:6]
        evidence = "; ".join(
            f"{item.name} from {item.context} at {item.source}" for item in examples
        )
        curl = generate_curl_command("GET", examples[0].source) if examples else None
        if category == "id_fields":
            findings.append(make_finding(
                check="parameter-discovery",
                severity="info",
                title="Possible object identifier parameters discovered",
                evidence=evidence,
                recommendation="Review these parameters manually for IDOR/BOLA with accounts you control.",
                category=CATEGORY_CHAINING,
                confidence=CONFIDENCE_MEDIUM,
                confidence_score=0.5,
                exploitability=EXPLOITABILITY_CONDITIONAL,
                finding_type=FINDING_TYPE_OBSERVATION,
                false_positive_notes="Parameter names alone do not prove authorization impact.",
                metadata={"category": category, "names": unique_names[:50]},
                curl_command=curl,
            ))
        elif category in {"file_fields", "redirect_fields", "debug_fields", "auth_fields"}:
            title = {
                "file_fields": "File/path-like parameters discovered",
                "redirect_fields": "Redirect/callback-like parameters discovered",
                "debug_fields": "Debug/test-like parameters discovered",
                "auth_fields": "Token/auth-like parameter names discovered",
            }[category]
            findings.append(make_finding(
                check="parameter-discovery",
                severity="info",
                title=title,
                evidence=evidence,
                recommendation="Use as manual review leads; validate behavior gently within program scope.",
                category=CATEGORY_CHAINING if category != "auth_fields" else CATEGORY_INFORMATIONAL,
                confidence=CONFIDENCE_LOW if category != "auth_fields" else CONFIDENCE_MEDIUM,
                confidence_score=0.4 if category != "auth_fields" else 0.55,
                exploitability=EXPLOITABILITY_CONDITIONAL if category != "auth_fields" else EXPLOITABILITY_NONE,
                finding_type=FINDING_TYPE_OBSERVATION if category != "auth_fields" else FINDING_TYPE_INFO,
                false_positive_notes="This is a passive hint, not a confirmed vulnerability.",
                metadata={"category": category, "names": unique_names[:50]},
                curl_command=curl,
            ))
    return findings


class _HintHtmlParser(HTMLParser):
    def __init__(self, source: str) -> None:
        super().__init__(convert_charrefs=True)
        self.source = source
        self.hints: list[ParamHint] = []

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        attr = {name.lower(): value for name, value in attrs if value is not None}
        names: list[tuple[str, str]] = []
        if tag in {"input", "textarea", "select"} and attr.get("name"):
            context = f"{tag}:{attr.get('type', 'field')}"
            names.append((attr["name"], context))
        if tag == "meta":
            for key in ("name", "property", "http-equiv"):
                if attr.get(key):
                    names.append((attr[key], f"meta:{key}"))
        for key, value in attr.items():
            if key.startswith("data-"):
                names.append((key[5:], "data-attribute"))
                if value and len(value) <= 80:
                    names.append((value, "data-attribute-value"))
        for name, context in names:
            hint = _hint_for_name(name, source=self.source, context=context)
            if hint is not None:
                self.hints.append(hint)


def _hint_for_name(name: str, *, source: str, context: str) -> ParamHint | None:
    cleaned = name.strip().strip("'\"").replace("-", "_")
    if len(cleaned) < 2 or len(cleaned) > 64:
        return None
    for category, patterns in PATTERNS.items():
        if any(re.search(pattern, cleaned) for pattern in patterns):
            return ParamHint(name=cleaned, category=category, source=source, context=context)
    return None


def _dedupe_hints(hints: list[ParamHint] | object) -> list[ParamHint]:
    seen: set[tuple[str, str, str]] = set()
    out: list[ParamHint] = []
    for hint in hints:
        key = (hint.name, hint.category, hint.source)
        if key in seen:
            continue
        seen.add(key)
        out.append(hint)
    return out
