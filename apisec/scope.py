"""Authorization scope and per-run request budgets."""
from __future__ import annotations

from dataclasses import dataclass, field
import fnmatch
import os
from typing import Any, Optional
from urllib.parse import urlparse

import yaml

from apisec.exceptions import BudgetExceeded, ScopeViolation


SCOPE_DEFAULT_PATH = "scope.yaml"


@dataclass
class ScopePolicy:
    name: str
    path: str
    authorized: bool
    allowed_hosts: list[str]
    forbidden_paths: list[str] = field(default_factory=list)
    request_budget: dict[str, int] = field(default_factory=dict)
    used_budget: dict[str, int] = field(default_factory=dict)

    def __post_init__(self) -> None:
        self.allowed_hosts = [host.lower().strip() for host in self.allowed_hosts if host]
        self.forbidden_paths = [path.strip() for path in self.forbidden_paths if path]
        if not self.authorized:
            raise ScopeViolation(
                f"{self.path}: authorized must be true before apisec sends traffic")
        if not self.allowed_hosts:
            raise ScopeViolation(f"{self.path}: allowed_hosts must not be empty")

    def assert_url(self, url: str, *, purpose: str = "request") -> None:
        parsed = urlparse(url)
        if parsed.scheme not in {"http", "https"} or not parsed.hostname:
            raise ScopeViolation(f"{purpose}: unsupported or invalid URL: {url}")
        host = parsed.hostname.lower()
        if not any(_host_matches(pattern, host) for pattern in self.allowed_hosts):
            allowed = ", ".join(self.allowed_hosts)
            raise ScopeViolation(
                f"{purpose}: host {host!r} is outside scope allowed_hosts=[{allowed}]")
        path = parsed.path or "/"
        for pattern in self.forbidden_paths:
            if _path_matches(pattern, path):
                raise ScopeViolation(
                    f"{purpose}: path {path!r} is forbidden by scope pattern {pattern!r}")

    def consume(self, kind: str, amount: int = 1) -> None:
        limit = self.request_budget.get(kind, self.request_budget.get("default"))
        if limit is None:
            return
        used = self.used_budget.get(kind, 0)
        if used + amount > int(limit):
            raise BudgetExceeded(
                f"request budget exceeded for {kind}: {used + amount}/{limit}")
        self.used_budget[kind] = used + amount

    def check_request(self, url: str, kind: str) -> None:
        self.assert_url(url, purpose=kind)
        self.consume(kind)

    def summary(self) -> dict[str, Any]:
        return {
            "name": self.name,
            "path": self.path,
            "authorized": self.authorized,
            "allowed_hosts": self.allowed_hosts,
            "forbidden_paths": self.forbidden_paths,
            "request_budget": self.request_budget,
            "used_budget": self.used_budget,
        }


def load_scope(path: str = SCOPE_DEFAULT_PATH, *, required: bool = True) -> Optional[ScopePolicy]:
    if not os.path.exists(path):
        if required:
            raise ScopeViolation(
                f"scope file not found: {path}. Create scope.yaml before sending traffic.")
        return None
    with open(path) as f:
        raw = yaml.safe_load(f) or {}
    if not isinstance(raw, dict):
        raise ScopeViolation(f"{path}: scope file must be a YAML mapping/object")
    budget = raw.get("request_budget", {}) or {}
    if not isinstance(budget, dict):
        raise ScopeViolation(f"{path}: request_budget must be a mapping")
    normalized_budget: dict[str, int] = {}
    for key, value in budget.items():
        try:
            limit = int(value)
        except (TypeError, ValueError) as exc:
            raise ScopeViolation(f"{path}: request_budget.{key} must be an integer") from exc
        if limit < 0:
            raise ScopeViolation(f"{path}: request_budget.{key} must be >= 0")
        normalized_budget[str(key)] = limit
    return ScopePolicy(
        name=str(raw.get("name") or "unnamed-scope"),
        path=path,
        authorized=bool(raw.get("authorized", False)),
        allowed_hosts=list(raw.get("allowed_hosts") or []),
        forbidden_paths=list(raw.get("forbidden_paths") or []),
        request_budget=normalized_budget,
    )


def validate_scope(path: str = SCOPE_DEFAULT_PATH) -> bool:
    try:
        scope = load_scope(path, required=True)
    except ScopeViolation as exc:
        print(f"[-] {exc}")
        return False
    print(f"[+] scope OK (name={scope.name}, allowed_hosts={scope.allowed_hosts}, "
          f"budget={scope.request_budget})")
    return True


def _host_matches(pattern: str, host: str) -> bool:
    pattern = pattern.lower().strip()
    if pattern == host:
        return True
    if pattern.startswith("*."):
        suffix = pattern[1:]
        return host.endswith(suffix) and host != pattern[2:]
    return fnmatch.fnmatch(host, pattern)


def _path_matches(pattern: str, path: str) -> bool:
    if not pattern.startswith("/"):
        pattern = "/" + pattern
    if any(char in pattern for char in "*?[]"):
        return fnmatch.fnmatch(path, pattern)
    return path == pattern or path.startswith(pattern.rstrip("/") + "/")
