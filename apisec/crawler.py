"""Low-noise same-scope crawler used by provider-free audits."""
from __future__ import annotations

import asyncio
from dataclasses import asdict, dataclass, field
from html.parser import HTMLParser
from typing import Optional
from urllib.parse import urldefrag, urljoin, urlparse, urlunparse
from urllib.robotparser import RobotFileParser

from apisec.http_client import SafeHttpClient
from apisec.param_discovery import ParamDiscovery, ParamHint
from apisec.scope import ScopePolicy


STATIC_EXTENSIONS = (
    ".7z", ".avi", ".bmp", ".css", ".csv", ".doc", ".docx", ".eot", ".gif",
    ".gz", ".ico", ".jpeg", ".jpg", ".js", ".map", ".mov", ".mp3", ".mp4",
    ".ogg", ".otf", ".pdf", ".png", ".rar", ".svg", ".tar", ".ttf", ".webm",
    ".webp", ".woff", ".woff2", ".xls", ".xlsx", ".zip",
)
SKIPPED_SCHEMES = ("javascript:", "mailto:", "tel:", "data:", "blob:")


@dataclass
class FormInput:
    """A form field discovered during passive HTML parsing."""

    name: str
    input_type: str = "text"

    def to_dict(self) -> dict:
        return asdict(self)


@dataclass
class FormInfo:
    """A form discovered during passive HTML parsing."""

    page_url: str
    action: str
    method: str
    inputs: list[FormInput] = field(default_factory=list)

    def to_dict(self) -> dict:
        data = asdict(self)
        data["inputs"] = [item.to_dict() for item in self.inputs]
        return data


@dataclass
class CrawlResult:
    """Result of a bounded crawl."""

    start_url: str
    urls: list[str]
    forms: list[FormInfo]
    js_files: list[str]
    query_urls: list[str]
    parameter_hints: list[ParamHint] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)

    def to_dict(self) -> dict:
        data = asdict(self)
        data["forms"] = [item.to_dict() for item in self.forms]
        data["parameter_hints"] = [item.to_dict() for item in self.parameter_hints]
        return data


class _PageParser(HTMLParser):
    def __init__(self, base_url: str) -> None:
        super().__init__(convert_charrefs=True)
        self.base_url = base_url
        self.links: set[str] = set()
        self.js_files: set[str] = set()
        self.forms: list[FormInfo] = []
        self._current_form: Optional[FormInfo] = None

    def handle_starttag(self, tag: str, attrs: list[tuple[str, Optional[str]]]) -> None:
        attr = {name.lower(): value for name, value in attrs if value is not None}
        if tag == "a" and attr.get("href"):
            self.links.add(urljoin(self.base_url, attr["href"]))
        elif tag == "script" and attr.get("src"):
            self.js_files.add(urljoin(self.base_url, attr["src"]))
        elif tag == "form":
            action = urljoin(self.base_url, attr.get("action") or self.base_url)
            self._current_form = FormInfo(
                page_url=self.base_url,
                action=action,
                method=(attr.get("method") or "GET").upper(),
                inputs=[],
            )
        elif self._current_form is not None and tag in {"input", "textarea", "select"}:
            name = attr.get("name")
            if name:
                self._current_form.inputs.append(
                    FormInput(name=name, input_type=attr.get("type") or tag)
                )

    def handle_endtag(self, tag: str) -> None:
        if tag == "form" and self._current_form is not None:
            if self._current_form.inputs:
                self.forms.append(self._current_form)
            self._current_form = None


class LightCrawler:
    """Bounded same-scope crawler with passive form and JavaScript discovery."""

    def __init__(
        self,
        client: SafeHttpClient,
        scope: ScopePolicy,
        *,
        max_depth: int = 2,
        max_urls: int = 100,
        respect_robots_txt: bool = True,
        user_agent: str = "apisec-crawler/0.2",
    ) -> None:
        self.client = client
        self.scope = scope
        self.max_depth = max(0, int(max_depth))
        self.max_urls = max(1, int(max_urls))
        self.respect_robots_txt = respect_robots_txt
        self.user_agent = user_agent
        self.visited: set[str] = set()
        self.queued: set[str] = set()
        self.forms: list[FormInfo] = []
        self.js_files: set[str] = set()
        self.query_urls: set[str] = set()
        self.parameter_hints: list[ParamHint] = []
        self.notes: list[str] = []
        self._robots: Optional[RobotFileParser] = None
        self._param_discovery = ParamDiscovery()

    async def crawl(self, start_url: str) -> CrawlResult:
        """Run the bounded crawl and return discovered URLs, forms, and JS files."""
        normalized_start = normalize_crawl_url(start_url)
        self._robots = await self._load_robots(normalized_start)
        queue: list[tuple[str, int]] = [(normalized_start, 0)]
        self.queued.add(normalized_start)

        while queue and len(self.visited) < self.max_urls:
            url, depth = queue.pop(0)
            if url in self.visited or depth > self.max_depth:
                continue
            if not self._allowed(url):
                continue
            if self._robots and not self._robots.can_fetch(self.user_agent, url):
                self.notes.append(f"robots.txt disallowed {url}")
                continue

            self.visited.add(url)
            if urlparse(url).query:
                self.query_urls.add(url)
                self.parameter_hints.extend(self._param_discovery.extract_from_url(url))

            response = await asyncio.to_thread(self.client.request, "GET", url)
            if response.response is None:
                self.notes.append(f"Could not fetch {url}: {response.error or 'no response'}")
                continue
            content_type = response.response.headers.get("content-type", "").lower()
            if "html" not in content_type and not response.response.text.lstrip().startswith("<"):
                continue

            parser = _PageParser(response.response.url)
            try:
                parser.feed(response.response.text[:300_000])
            except Exception as exc:
                self.notes.append(f"HTML parse failed for {url}: {exc.__class__.__name__}: {exc}")
                continue

            self.forms.extend(parser.forms)
            self.parameter_hints.extend(
                self._param_discovery.extract_from_html(response.response.text, source=response.response.url)
            )
            for js_url in parser.js_files:
                normalized_js = normalize_crawl_url(js_url)
                if self._allowed(normalized_js):
                    self.js_files.add(normalized_js)

            if depth >= self.max_depth:
                continue
            for link in sorted(parser.links):
                normalized = normalize_crawl_url(link)
                if not normalized or normalized in self.queued or normalized in self.visited:
                    continue
                if not is_crawl_candidate(normalized) or not self._allowed(normalized):
                    continue
                if len(self.queued) >= self.max_urls:
                    break
                self.queued.add(normalized)
                queue.append((normalized, depth + 1))

        return CrawlResult(
            start_url=normalized_start,
            urls=sorted(self.visited),
            forms=self.forms,
            js_files=sorted(self.js_files),
            query_urls=sorted(self.query_urls),
            parameter_hints=_dedupe_parameter_hints(self.parameter_hints),
            notes=self.notes,
        )

    async def _load_robots(self, start_url: str) -> Optional[RobotFileParser]:
        if not self.respect_robots_txt:
            return None
        parsed = urlparse(start_url)
        robots_url = urlunparse((parsed.scheme, parsed.netloc, "/robots.txt", "", "", ""))
        try:
            result = await asyncio.to_thread(self.client.request, "GET", robots_url)
            if result.response is None or result.response.status_code >= 400:
                return None
            parser = RobotFileParser(robots_url)
            parser.parse(result.response.text.splitlines())
            return parser
        except Exception as exc:
            self.notes.append(f"robots.txt check failed: {exc.__class__.__name__}: {exc}")
            return None

    def _allowed(self, url: str) -> bool:
        try:
            self.scope.assert_url(url, purpose="crawl")
            return True
        except Exception:
            return False


def normalize_crawl_url(url: str) -> str:
    """Normalize a URL for crawler de-duplication."""
    if not url:
        return ""
    url, _fragment = urldefrag(url.strip())
    parsed = urlparse(url)
    if parsed.scheme not in {"http", "https"} or not parsed.hostname:
        return ""
    path = parsed.path or "/"
    return urlunparse((parsed.scheme, parsed.netloc.lower(), path, "", parsed.query, ""))


def is_crawl_candidate(url: str) -> bool:
    """Return True when a URL is a reasonable low-noise HTML crawl candidate."""
    lowered = url.lower()
    if lowered.startswith(SKIPPED_SCHEMES):
        return False
    path = urlparse(url).path.lower()
    return not any(path.endswith(ext) for ext in STATIC_EXTENSIONS)


def _dedupe_parameter_hints(hints: list[ParamHint]) -> list[ParamHint]:
    seen: set[tuple[str, str, str]] = set()
    out: list[ParamHint] = []
    for hint in hints:
        key = (hint.name, hint.category, hint.source)
        if key in seen:
            continue
        seen.add(key)
        out.append(hint)
    return out
