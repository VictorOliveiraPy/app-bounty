"""Lightweight JavaScript source-to-sink flow analysis.

This module intentionally avoids broad "dangerous pattern" findings. It only
returns flows where a user-controllable source reaches a risky sink through a
direct expression, a small variable chain, or a simple source-returning
function.
"""
from __future__ import annotations

from dataclasses import dataclass
import logging
import re
from typing import Any, Optional

from apisec.redaction import redact


LOGGER = logging.getLogger(__name__)


IDENT_RE = r"[A-Za-z_$][\w$]*"


@dataclass(frozen=True)
class SinkSpec:
    """A sink regex with the expression group that should be taint-checked."""

    name: str
    display: str
    pattern: str
    vulnerability_type: str


@dataclass(frozen=True)
class Taint:
    """A tainted variable or function return value."""

    source: str
    source_key: str
    depth: int
    line: int


@dataclass(frozen=True)
class FlowEvidence:
    """The source and confidence chosen for one sink expression."""

    source: str
    source_key: str
    confidence: str
    via: str


class JSFlowAnalyzer:
    """Analyze lightweight source-to-sink data flow in JavaScript."""

    SOURCES = {
        "location_hash": r"\blocation\.hash\b",
        "location_search": r"\blocation\.search\b",
        "location_href_read": r"\blocation\.href\b(?!\s*=)",
        "document_url": r"\bdocument\.URL\b",
        "document_documentURI": r"\bdocument\.documentURI\b",
        "document_referrer": r"\bdocument\.referrer\b",
        "window_name": r"\bwindow\.name\b",
        "url_search_params": r"\bnew\s+URLSearchParams\s*\([^)]*location\.search",
        "postMessage_data": r"\b[A-Za-z_$][\w$]*\s*\.\s*data\b",
        "cookie": r"\bdocument\.cookie\b",
        "local_storage": r"\blocalStorage(?:\.\w+|\s*\[|\s*\.getItem\s*\()",
        "session_storage": r"\bsessionStorage(?:\.\w+|\s*\[|\s*\.getItem\s*\()",
    }

    SINKS = {
        "eval": r"\beval\s*\(",
        "function": r"\bnew\s+Function\s*\(",
        "setTimeout_string": r"\bsetTimeout\s*\(\s*[\"'`]",
        "setInterval_string": r"\bsetInterval\s*\(\s*[\"'`]",
        "innerHTML": r"\.innerHTML\s*=",
        "outerHTML": r"\.outerHTML\s*=",
        "insertAdjacentHTML": r"\.insertAdjacentHTML\s*\(",
        "document_write": r"\bdocument\.write\s*\(",
        "document_writeln": r"\bdocument\.writeln\s*\(",
        "location_href_write": r"\blocation\.href\s*=",
        "location_assign": r"\blocation\.assign\s*\(",
        "location_replace": r"\blocation\.replace\s*\(",
        "element_src": r"\.src\s*=\s*(?![\"'`]?(?:http|https|//))",
        "websocket_dynamic": r"\bnew\s+WebSocket\s*\(\s*[^\"'`]",
        "fetch_dynamic": r"\bfetch\s*\(\s*[^\"'`]",
        "xhr_dynamic": r"\.open\s*\(\s*[^,]+,\s*[^\"'`]",
        "postMessage_wildcard": r"\bpostMessage\s*\(\s*[^,]+,\s*[\"'`]\*[\"'`]",
        "prototype_pollution_object_assign": r"\bObject\.assign\s*\([^;]{0,800}\bJSON\.parse\s*\(",
    }

    SOURCE_LABELS = {
        "location_hash": "location.hash",
        "location_search": "location.search",
        "location_href_read": "location.href",
        "document_url": "document.URL",
        "document_documentURI": "document.documentURI",
        "document_referrer": "document.referrer",
        "window_name": "window.name",
        "url_search_params": "URLSearchParams(location.search)",
        "postMessage_data": "postMessage data",
        "cookie": "document.cookie",
        "local_storage": "localStorage",
        "session_storage": "sessionStorage",
    }

    SINK_SPECS = (
        SinkSpec("eval", "eval", r"\beval\s*\(\s*(?P<expr>[^;]{0,800})\)", "dom_xss"),
        SinkSpec("function", "Function", r"\bnew\s+Function\s*\(\s*(?P<expr>[^;]{0,800})\)", "dom_xss"),
        SinkSpec("setTimeout", "setTimeout", r"\bsetTimeout\s*\(\s*(?P<expr>[^,;]{0,800})", "dom_xss"),
        SinkSpec("setInterval", "setInterval", r"\bsetInterval\s*\(\s*(?P<expr>[^,;]{0,800})", "dom_xss"),
        SinkSpec("innerHTML", "innerHTML", r"\.[Ii]nnerHTML\s*=\s*(?P<expr>[^;]{0,800})", "dom_xss"),
        SinkSpec("outerHTML", "outerHTML", r"\.[Oo]uterHTML\s*=\s*(?P<expr>[^;]{0,800})", "dom_xss"),
        SinkSpec("insertAdjacentHTML", "insertAdjacentHTML", r"\.insertAdjacentHTML\s*\([^,]+,\s*(?P<expr>[^;]{0,800})\)", "dom_xss"),
        SinkSpec("document_write", "document.write", r"\bdocument\.write(?:ln)?\s*\(\s*(?P<expr>[^;]{0,800})\)", "dom_xss"),
        SinkSpec("location_href_write", "location.href", r"\blocation\.href\s*=\s*(?P<expr>[^;]{0,800})", "open_redirect"),
        SinkSpec("location_assign", "location.assign", r"\blocation\.assign\s*\(\s*(?P<expr>[^;]{0,800})\)", "open_redirect"),
        SinkSpec("location_replace", "location.replace", r"\blocation\.replace\s*\(\s*(?P<expr>[^;]{0,800})\)", "open_redirect"),
        SinkSpec("element_src", "element.src", r"\.src\s*=\s*(?P<expr>[^;]{0,800})", "client_side_injection"),
        SinkSpec("websocket_dynamic", "WebSocket", r"\bnew\s+WebSocket\s*\(\s*(?P<expr>[^;]{0,800})\)", "client_side_injection"),
        SinkSpec("fetch_dynamic", "fetch", r"\bfetch\s*\(\s*(?P<expr>[^,;]{0,800})", "client_side_injection"),
        SinkSpec("xhr_dynamic", "XMLHttpRequest.open", r"\.open\s*\(\s*[^,]+,\s*(?P<expr>[^,;]{0,800})", "client_side_injection"),
        SinkSpec("postMessage_wildcard", "postMessage('*')", r"\bpostMessage\s*\(\s*(?P<expr>[^,;]{0,800}),\s*[\"'`]\*[\"'`]", "postmessage_wildcard"),
        SinkSpec("prototype_pollution_object_assign", "Object.assign(JSON.parse())", r"\bObject\.assign\s*\([^;]{0,800}\bJSON\.parse\s*\(\s*(?P<expr>[^;)]{0,800})\)", "prototype_pollution"),
    )

    PREVIOUS_FINDINGS_SUPPRESSED = ["id", "path", "url", "test", "debug"]

    def analyze(self, js_content: str, js_url: str = "<inline>") -> dict[str, Any]:
        """Return high/medium confidence JavaScript source-to-sink flows."""
        content = _strip_comments_keep_lines(js_content[:1_000_000])
        tainted_vars = self._collect_tainted_variables(content)
        tainted_functions = self._collect_tainted_functions(content, tainted_vars)
        flows, orphaned_sinks, used_source_lines = self._find_flows(
            content,
            tainted_vars,
            tainted_functions,
        )
        orphaned_sources = self._find_orphaned_sources(content, used_source_lines)
        ignored = len(orphaned_sources) + len(orphaned_sinks)
        LOGGER.info(
            "JS flow analysis %s: flows=%d ignored=%d orphaned_sources=%d orphaned_sinks=%d",
            js_url,
            len(flows),
            ignored,
            len(orphaned_sources),
            len(orphaned_sinks),
        )
        return {
            "flows": flows,
            "flows_found": flows,
            "orphaned_sources": orphaned_sources,
            "orphaned_sinks": orphaned_sinks,
            "false_positives_avoided": ignored,
            "previous_findings_suppressed": list(self.PREVIOUS_FINDINGS_SUPPRESSED),
        }

    def _collect_tainted_variables(self, content: str) -> dict[str, Taint]:
        tainted: dict[str, Taint] = {}
        assignment_re = re.compile(
            rf"(?<![.\w$])(?:\b(?:let|const|var)\s+)?(?P<name>{IDENT_RE})\s*=\s*(?P<expr>[^;]{{0,800}})",
            re.IGNORECASE | re.DOTALL,
        )
        for _ in range(3):
            changed = False
            for match in assignment_re.finditer(content):
                name = match.group("name")
                expr = match.group("expr")
                if name in {"location", "document", "window", "this"}:
                    continue
                evidence = self._evidence_for_expression(
                    expr,
                    content,
                    match.start("expr"),
                    tainted,
                    {},
                    for_assignment=True,
                )
                if not evidence:
                    continue
                depth = 1 if evidence.via == "direct_source" else 2
                previous = tainted.get(name)
                if previous and previous.depth <= depth:
                    continue
                tainted[name] = Taint(
                    source=evidence.source,
                    source_key=evidence.source_key,
                    depth=depth,
                    line=_line_for(content, match.start("name")),
                )
                changed = True
            if not changed:
                break
        return tainted

    def _collect_tainted_functions(
        self,
        content: str,
        tainted_vars: dict[str, Taint],
    ) -> dict[str, Taint]:
        tainted: dict[str, Taint] = {}
        function_re = re.compile(
            rf"\bfunction\s+(?P<name>{IDENT_RE})\s*\([^)]*\)\s*\{{(?P<body>.{{0,2500}}?)\}}",
            re.IGNORECASE | re.DOTALL,
        )
        arrow_re = re.compile(
            rf"\b(?:const|let|var)\s+(?P<name>{IDENT_RE})\s*=\s*(?:\([^)]*\)|{IDENT_RE})?\s*=>\s*(?P<body>[^;]{{0,800}})",
            re.IGNORECASE | re.DOTALL,
        )
        for match in list(function_re.finditer(content)) + list(arrow_re.finditer(content)):
            body = match.group("body")
            return_exprs = re.findall(r"\breturn\s+([^;}]{0,800})", body, flags=re.IGNORECASE)
            if not return_exprs and "=>" in match.group(0):
                return_exprs = [body]
            for expr in return_exprs:
                evidence = self._evidence_for_expression(
                    expr,
                    content,
                    match.start("body"),
                    tainted_vars,
                    {},
                    for_assignment=True,
                )
                if not evidence:
                    continue
                tainted[match.group("name")] = Taint(
                    source=evidence.source,
                    source_key=evidence.source_key,
                    depth=2,
                    line=_line_for(content, match.start("name")),
                )
                break
        return tainted

    def _find_flows(
        self,
        content: str,
        tainted_vars: dict[str, Taint],
        tainted_functions: dict[str, Taint],
    ) -> tuple[list[dict[str, Any]], list[dict[str, Any]], set[int]]:
        flows: list[dict[str, Any]] = []
        orphaned_sinks: list[dict[str, Any]] = []
        used_source_lines: set[int] = set()
        seen: set[tuple[int, str, str]] = set()
        for sink in self.SINK_SPECS:
            for match in re.finditer(sink.pattern, content, flags=re.IGNORECASE | re.DOTALL):
                expr = (match.groupdict().get("expr") or "").strip()
                line = _line_for(content, match.start())
                evidence = self._evidence_for_expression(
                    expr,
                    content,
                    match.start("expr") if "expr" in match.groupdict() else match.start(),
                    tainted_vars,
                    tainted_functions,
                    for_assignment=False,
                )
                if not evidence:
                    orphaned_sinks.append({
                        "sink": sink.display,
                        "line": line,
                        "code_snippet": _statement_snippet(content, match.start()),
                    })
                    continue
                snippet = _statement_snippet(content, match.start())
                key = (line, sink.display, evidence.source)
                if key in seen:
                    continue
                seen.add(key)
                used_source_lines.add(line)
                flow = {
                    "source": evidence.source,
                    "source_key": evidence.source_key,
                    "sink": sink.display,
                    "sink_key": sink.name,
                    "code_snippet": snippet,
                    "code": snippet,
                    "confidence": evidence.confidence,
                    "line": line,
                    "via": evidence.via,
                    "vulnerability_type": sink.vulnerability_type,
                    "vulnerability": _vulnerability_label(sink.vulnerability_type),
                }
                flows.append(flow)
        flows.sort(key=lambda item: (item["line"], item["sink"], item["source"]))
        return flows, orphaned_sinks[:100], used_source_lines

    def _find_orphaned_sources(self, content: str, used_source_lines: set[int]) -> list[dict[str, Any]]:
        out: list[dict[str, Any]] = []
        for key, pattern in self.SOURCES.items():
            for match in re.finditer(pattern, content, flags=re.IGNORECASE | re.DOTALL):
                if key == "postMessage_data" and not _is_message_context(content, match.start()):
                    continue
                if _inside_single_or_double_quote(content, match.start()):
                    continue
                line = _line_for(content, match.start())
                if line in used_source_lines:
                    continue
                out.append({
                    "source": self.SOURCE_LABELS.get(key, key),
                    "line": line,
                    "code_snippet": _statement_snippet(content, match.start()),
                })
                if len(out) >= 100:
                    return out
        return out

    def _evidence_for_expression(
        self,
        expr: str,
        content: str,
        absolute_expr_start: int,
        tainted_vars: dict[str, Taint],
        tainted_functions: dict[str, Taint],
        *,
        for_assignment: bool,
    ) -> Optional[FlowEvidence]:
        direct = self._direct_source_in_expression(expr, content, absolute_expr_start)
        if direct:
            return FlowEvidence(
                source=direct[1],
                source_key=direct[0],
                confidence=_direct_confidence(direct[0], for_assignment=for_assignment),
                via="direct_source",
            )

        template = self._template_taint(expr, content, absolute_expr_start, tainted_vars)
        if template:
            return template

        for name, taint in sorted(tainted_vars.items(), key=lambda item: len(item[0]), reverse=True):
            if re.search(rf"(?<![\w$]){re.escape(name)}(?![\w$])", expr):
                return FlowEvidence(
                    source=taint.source,
                    source_key=taint.source_key,
                    confidence="medium",
                    via=f"variable:{name}",
                )

        for name, taint in sorted(tainted_functions.items(), key=lambda item: len(item[0]), reverse=True):
            if re.search(rf"(?<![\w$]){re.escape(name)}\s*\(", expr):
                return FlowEvidence(
                    source=taint.source,
                    source_key=taint.source_key,
                    confidence="medium",
                    via=f"function:{name}",
                )
        return None

    def _direct_source_in_expression(
        self,
        expr: str,
        content: str,
        absolute_expr_start: int,
    ) -> Optional[tuple[str, str]]:
        for key, pattern in self.SOURCES.items():
            for match in re.finditer(pattern, expr, flags=re.IGNORECASE | re.DOTALL):
                absolute = absolute_expr_start + match.start()
                if key == "postMessage_data" and not _is_message_context(content, absolute):
                    continue
                if _inside_single_or_double_quote(expr, match.start()):
                    continue
                return key, self.SOURCE_LABELS.get(key, key)
        return None

    def _template_taint(
        self,
        expr: str,
        content: str,
        absolute_expr_start: int,
        tainted_vars: dict[str, Taint],
    ) -> Optional[FlowEvidence]:
        for template_match in re.finditer(r"`(?P<body>[^`]{0,1200})`", expr, flags=re.DOTALL):
            body = template_match.group("body")
            for interpolation in re.finditer(r"\$\{(?P<expr>[^}]{0,500})\}", body, flags=re.DOTALL):
                inner = interpolation.group("expr")
                absolute_inner = absolute_expr_start + template_match.start("body") + interpolation.start("expr")
                direct = self._direct_source_in_expression(inner, content, absolute_inner)
                if direct:
                    return FlowEvidence(
                        source=direct[1],
                        source_key=direct[0],
                        confidence="high",
                        via="template_literal",
                    )
                for name, taint in tainted_vars.items():
                    if re.search(rf"(?<![\w$]){re.escape(name)}(?![\w$])", inner):
                        return FlowEvidence(
                            source=taint.source,
                            source_key=taint.source_key,
                            confidence="medium",
                            via=f"template_variable:{name}",
                        )
        return None


def _direct_confidence(source_key: str, *, for_assignment: bool) -> str:
    if for_assignment:
        return "medium"
    if source_key in {"cookie", "local_storage", "session_storage"}:
        return "medium"
    return "high"


def _vulnerability_label(vulnerability_type: str) -> str:
    return {
        "dom_xss": "DOM XSS",
        "open_redirect": "Client-side open redirect",
        "client_side_injection": "Client-side injection",
        "postmessage_wildcard": "postMessage wildcard origin",
        "prototype_pollution": "Client-side prototype pollution",
    }.get(vulnerability_type, vulnerability_type)


def _strip_comments_keep_lines(content: str) -> str:
    content = re.sub(r"/\*.*?\*/", lambda m: "\n" * m.group(0).count("\n"), content, flags=re.DOTALL)
    return re.sub(r"//[^\n\r]*", "", content)


def _line_for(content: str, index: int) -> int:
    return content.count("\n", 0, max(0, index)) + 1


def _statement_snippet(content: str, index: int, *, max_len: int = 260) -> str:
    start_candidates = [content.rfind(";", 0, index), content.rfind("\n", 0, index)]
    start = max(start_candidates) + 1
    end_candidates = [pos for pos in (content.find(";", index), content.find("\n", index)) if pos != -1]
    end = min(end_candidates) if end_candidates else min(len(content), index + max_len)
    snippet = " ".join(content[start:end].strip().split())
    return redact(snippet, max_len=max_len)


def _inside_single_or_double_quote(text: str, index: int) -> bool:
    quote: Optional[str] = None
    escaped = False
    for char in text[:index]:
        if escaped:
            escaped = False
            continue
        if char == "\\":
            escaped = True
            continue
        if quote:
            if char == quote:
                quote = None
            continue
        if char in {"'", '"'}:
            quote = char
    return quote is not None


def _is_message_context(content: str, index: int) -> bool:
    window = content[max(0, index - 1200):index + 300].lower()
    return (
        "message" in window
        and ("addeventlistener" in window or "onmessage" in window)
    )
