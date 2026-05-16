"""Passive OpenAPI import.

Builds route inventory and review checklists from a local OpenAPI/Swagger
document. It never sends requests and never follows remote refs.
"""
from __future__ import annotations

from datetime import datetime, timezone
import json
import os
import re
from typing import Any

import yaml


HTTP_METHODS = {"get", "put", "post", "delete", "patch", "head", "options", "trace"}
STATE_CHANGING = {"post", "put", "patch", "delete"}
ADMIN_MARKERS = ("admin", "internal", "staff", "moderator", "debug", "dev")
LIST_MARKERS = ("list", "search", "query", "page", "limit", "offset", "cursor")
ID_MARKERS = ("id", "uuid", "slug", "key")
OBJECT_ID_RE = re.compile(
    r"(?i)(\{[^}]*(id|uuid|slug|key)[^}]*\}|[/_.-](id|uuid|slug|key)([/_.-]|$))"
)


def import_openapi(spec_path: str, *, json_out: str | None = None,
                   md_out: str | None = None) -> dict[str, Any]:
    spec = load_spec(spec_path)
    inventory = build_inventory(spec, spec_path=spec_path)
    if json_out:
        write_json(inventory, json_out)
    if md_out:
        write_markdown(inventory, md_out)
    return inventory


def load_spec(path: str) -> dict[str, Any]:
    with open(path) as f:
        raw = yaml.safe_load(f)
    if not isinstance(raw, dict):
        raise ValueError(f"{path}: OpenAPI document must be a mapping/object")
    if "openapi" not in raw and "swagger" not in raw:
        raise ValueError(f"{path}: missing openapi/swagger version field")
    if "paths" not in raw or not isinstance(raw["paths"], dict):
        raise ValueError(f"{path}: missing paths mapping")
    return raw


def build_inventory(spec: dict[str, Any], *, spec_path: str) -> dict[str, Any]:
    operations: list[dict[str, Any]] = []
    global_security = spec.get("security")
    for path, path_item in sorted((spec.get("paths") or {}).items()):
        if not isinstance(path_item, dict):
            continue
        path_params = path_item.get("parameters") or []
        for method, operation in sorted(path_item.items()):
            if method.lower() not in HTTP_METHODS or not isinstance(operation, dict):
                continue
            op = _operation_inventory(
                spec,
                path=path,
                method=method.upper(),
                operation=operation,
                inherited_parameters=path_params,
                global_security=global_security,
            )
            operations.append(op)
    summary = _summary(operations)
    return {
        "source": spec_path,
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "title": (spec.get("info") or {}).get("title"),
        "version": (spec.get("info") or {}).get("version"),
        "openapi_version": spec.get("openapi") or spec.get("swagger"),
        "servers": _servers(spec),
        "summary": summary,
        "operations": operations,
    }


def write_json(inventory: dict[str, Any], path: str) -> str:
    with open(path, "w") as f:
        json.dump(inventory, f, indent=2, ensure_ascii=False)
        f.write("\n")
    _chmod_private(path)
    return path


def write_markdown(inventory: dict[str, Any], path: str) -> str:
    lines = [
        "# apisec — OpenAPI Passive Inventory",
        "",
        f"- **Source**: `{inventory['source']}`",
        f"- **Title**: {inventory.get('title') or 'n/a'}",
        f"- **Version**: {inventory.get('version') or 'n/a'}",
        f"- **OpenAPI**: {inventory.get('openapi_version') or 'n/a'}",
        f"- **Generated at**: `{inventory['generated_at']}`",
        "",
        "## Summary",
        "",
        "| Metric | Count |",
        "|---|---:|",
    ]
    for key, value in inventory["summary"].items():
        lines.append(f"| {key} | {value} |")
    lines.extend(["", "## Operations", ""])
    for op in inventory["operations"]:
        auth = "auth" if op["auth_required"] else "public"
        lines.append(f"### {op['method']} `{op['path']}`")
        lines.append("")
        lines.append(f"- **Operation ID**: `{op.get('operation_id') or 'n/a'}`")
        lines.append(f"- **Auth**: {auth}")
        lines.append(f"- **Tags**: {', '.join(op.get('tags') or []) or 'n/a'}")
        lines.append(f"- **Parameters**: path={op['parameter_counts']['path']}, "
                     f"query={op['parameter_counts']['query']}, "
                     f"header={op['parameter_counts']['header']}")
        lines.append(f"- **Request content types**: "
                     f"{', '.join(op.get('request_content_types') or []) or 'n/a'}")
        lines.append(f"- **Responses**: {', '.join(op.get('response_codes') or []) or 'n/a'}")
        if op.get("risk_notes"):
            lines.append("- **Review checklist**:")
            for risk in op["risk_notes"]:
                lines.append(f"  - [{risk['severity'].upper()}] {risk['note']}")
        else:
            lines.append("- **Review checklist**: no obvious passive review flags.")
        lines.append("")
    with open(path, "w") as f:
        f.write("\n".join(lines).rstrip() + "\n")
    _chmod_private(path)
    return path


def _operation_inventory(spec: dict[str, Any], *, path: str, method: str,
                         operation: dict[str, Any],
                         inherited_parameters: list[Any],
                         global_security: Any) -> dict[str, Any]:
    params = _parameters(spec, inherited_parameters, operation.get("parameters") or [])
    request_body = _request_body(spec, operation)
    responses = operation.get("responses") or {}
    response_codes = sorted(str(code) for code in responses.keys())
    auth_required = _auth_required(operation, global_security)
    op = {
        "method": method,
        "path": path,
        "operation_id": operation.get("operationId"),
        "summary": operation.get("summary"),
        "tags": operation.get("tags") or [],
        "deprecated": bool(operation.get("deprecated", False)),
        "auth_required": auth_required,
        "security": operation.get("security", global_security),
        "parameters": params,
        "parameter_counts": _parameter_counts(params),
        "request_content_types": sorted(request_body.keys()),
        "request_fields": _request_fields(spec, request_body),
        "response_codes": response_codes,
        "risk_notes": [],
    }
    op["risk_notes"] = _risk_notes(op)
    return op


def _parameters(spec: dict[str, Any], path_params: list[Any],
                op_params: list[Any]) -> list[dict[str, Any]]:
    merged = []
    for param in [*path_params, *op_params]:
        param = _resolve_ref(spec, param)
        if not isinstance(param, dict):
            continue
        schema = param.get("schema") if isinstance(param.get("schema"), dict) else {}
        merged.append({
            "name": param.get("name"),
            "in": param.get("in"),
            "required": bool(param.get("required", False)),
            "schema_type": schema.get("type") or param.get("type"),
        })
    return merged


def _request_body(spec: dict[str, Any], operation: dict[str, Any]) -> dict[str, Any]:
    body = operation.get("requestBody")
    if body:
        body = _resolve_ref(spec, body)
        if isinstance(body, dict):
            content = body.get("content") or {}
            if isinstance(content, dict):
                return content

    # Swagger/OpenAPI 2.0 models request bodies as parameters.
    content: dict[str, Any] = {}
    form_props: dict[str, Any] = {}
    consumes = operation.get("consumes") or spec.get("consumes") or ["application/json"]
    for param in operation.get("parameters") or []:
        param = _resolve_ref(spec, param)
        if not isinstance(param, dict):
            continue
        location = param.get("in")
        if location == "body":
            for ctype in consumes:
                content[str(ctype)] = {"schema": param.get("schema") or {}}
        elif location == "formData":
            schema = param.get("schema") if isinstance(param.get("schema"), dict) else None
            form_props[str(param.get("name") or "field")] = schema or {
                "type": param.get("type") or "string"
            }
    if form_props:
        content.setdefault("application/x-www-form-urlencoded", {
            "schema": {"type": "object", "properties": form_props}
        })
    return content


def _request_fields(spec: dict[str, Any], content: dict[str, Any]) -> dict[str, list[str]]:
    out = {}
    for ctype, media in content.items():
        schema = _resolve_ref(spec, (media or {}).get("schema")) if isinstance(media, dict) else None
        out[ctype] = sorted(_schema_fields(spec, schema))[:100]
    return out


def _schema_fields(spec: dict[str, Any], schema: Any, *, prefix: str = "",
                   depth: int = 0) -> set[str]:
    schema = _resolve_ref(spec, schema)
    if not isinstance(schema, dict) or depth > 3:
        return set()
    if "allOf" in schema or "oneOf" in schema or "anyOf" in schema:
        fields = set()
        for key in ("allOf", "oneOf", "anyOf"):
            for item in schema.get(key) or []:
                fields |= _schema_fields(spec, item, prefix=prefix, depth=depth + 1)
        return fields
    if schema.get("type") == "array":
        return _schema_fields(spec, schema.get("items"), prefix=prefix, depth=depth + 1)
    props = schema.get("properties") or {}
    if not isinstance(props, dict):
        return set()
    fields = set()
    for name, child in props.items():
        full = f"{prefix}.{name}" if prefix else str(name)
        fields.add(full)
        fields |= _schema_fields(spec, child, prefix=full, depth=depth + 1)
    return fields


def _resolve_ref(spec: dict[str, Any], value: Any) -> Any:
    if not isinstance(value, dict) or "$ref" not in value:
        return value
    ref = value["$ref"]
    if not isinstance(ref, str) or not ref.startswith("#/"):
        return {"x-apisec-unresolved-ref": ref}
    cur: Any = spec
    for part in ref[2:].split("/"):
        part = part.replace("~1", "/").replace("~0", "~")
        if not isinstance(cur, dict) or part not in cur:
            return {"x-apisec-unresolved-ref": ref}
        cur = cur[part]
    return cur


def _auth_required(operation: dict[str, Any], global_security: Any) -> bool:
    security = operation["security"] if "security" in operation else global_security
    if security is None:
        return False
    if security == []:
        return False
    return True


def _parameter_counts(params: list[dict[str, Any]]) -> dict[str, int]:
    counts = {"path": 0, "query": 0, "header": 0, "cookie": 0}
    for param in params:
        loc = str(param.get("in") or "")
        if loc in counts:
            counts[loc] += 1
    return counts


def _risk_notes(op: dict[str, Any]) -> list[dict[str, str]]:
    notes: list[dict[str, str]] = []
    method = op["method"].lower()
    path = op["path"].lower()
    joined = " ".join([
        path,
        str(op.get("operation_id") or "").lower(),
        " ".join(str(tag).lower() for tag in op.get("tags") or []),
    ])
    if method in STATE_CHANGING and not op["auth_required"]:
        notes.append({"severity": "high",
                      "note": "State-changing operation appears unauthenticated in the spec."})
    if _has_object_identifier(op, path):
        notes.append({"severity": "medium",
                      "note": "Review object-level authorization for path/object identifiers."})
    if method in STATE_CHANGING and op.get("request_fields"):
        notes.append({"severity": "medium",
                      "note": "Review writable-field allowlists and mass assignment handling."})
    if any(marker in joined for marker in ADMIN_MARKERS):
        notes.append({"severity": "medium",
                      "note": "Admin/internal-looking route; verify exposure, role checks, and logging."})
    if method == "get" and (
        op["parameter_counts"]["query"] or any(marker in joined for marker in LIST_MARKERS)
    ):
        notes.append({"severity": "low",
                      "note": "Review pagination, filtering, rate limits, and data minimization."})
    if op["auth_required"] and not {"401", "403"} & set(op.get("response_codes") or []):
        notes.append({"severity": "low",
                      "note": "Protected operation does not document 401/403 responses."})
    if "429" not in set(op.get("response_codes") or []):
        notes.append({"severity": "info",
                      "note": "Rate-limit response is not documented."})
    if op.get("deprecated"):
        notes.append({"severity": "info",
                      "note": "Deprecated operation; confirm it is still needed and monitored."})
    return notes


def _has_object_identifier(op: dict[str, Any], path: str) -> bool:
    for param in op.get("parameters") or []:
        if param.get("in") != "path":
            continue
        name = str(param.get("name") or "").lower()
        if any(marker in name for marker in ID_MARKERS):
            return True
    return bool(OBJECT_ID_RE.search(path))


def _servers(spec: dict[str, Any]) -> list[str]:
    if "servers" in spec and isinstance(spec["servers"], list):
        return [str(item.get("url")) for item in spec["servers"] if isinstance(item, dict)]
    host = spec.get("host")
    base_path = spec.get("basePath", "")
    schemes = spec.get("schemes") or ["https"]
    if host:
        return [f"{scheme}://{host}{base_path}" for scheme in schemes]
    return []


def _summary(operations: list[dict[str, Any]]) -> dict[str, Any]:
    by_method: dict[str, int] = {}
    risk_counts = {"high": 0, "medium": 0, "low": 0, "info": 0}
    public_ops = 0
    state_changing = 0
    for op in operations:
        by_method[op["method"]] = by_method.get(op["method"], 0) + 1
        if not op["auth_required"]:
            public_ops += 1
        if op["method"].lower() in STATE_CHANGING:
            state_changing += 1
        for risk in op.get("risk_notes") or []:
            sev = risk.get("severity", "info")
            risk_counts[sev] = risk_counts.get(sev, 0) + 1
    return {
        "operation_count": len(operations),
        "public_operation_count": public_ops,
        "state_changing_operation_count": state_changing,
        "by_method": by_method,
        "risk_note_counts": risk_counts,
    }


def _chmod_private(path: str) -> None:
    try:
        os.chmod(path, 0o600)
    except OSError:
        pass
