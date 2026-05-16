"""Optional local plugin loading for provider-free audits."""
from __future__ import annotations

from dataclasses import dataclass
import importlib.util
from pathlib import Path
from typing import Any, Protocol

from apisec.audit import AuditResult
from apisec.findings import Finding


class AuditPlugin(Protocol):
    """Protocol for optional audit plugins."""

    name: str

    def check(self, result: AuditResult) -> list[Finding]:
        """Return findings derived from the completed audit result."""


@dataclass
class PluginRun:
    """Result from one optional audit plugin."""

    path: str
    name: str
    findings: list[Finding]
    error: str | None = None


def run_audit_plugins(result: AuditResult, plugin_paths: list[str]) -> list[PluginRun]:
    """Load and run optional local audit plugins against an audit result."""
    runs: list[PluginRun] = []
    for plugin_path in plugin_paths:
        try:
            plugin = load_audit_plugin(plugin_path)
            findings = plugin.check(result)
            if not isinstance(findings, list):
                raise TypeError("plugin check() must return list[Finding]")
            runs.append(PluginRun(
                path=plugin_path,
                name=getattr(plugin, "name", Path(plugin_path).stem),
                findings=findings,
            ))
        except Exception as exc:
            runs.append(PluginRun(
                path=plugin_path,
                name=Path(plugin_path).stem,
                findings=[],
                error=f"{exc.__class__.__name__}: {exc}",
            ))
    return runs


def load_audit_plugin(path: str) -> AuditPlugin:
    """Load one audit plugin from a Python file."""
    plugin_path = Path(path)
    if not plugin_path.exists():
        raise FileNotFoundError(path)
    module_name = f"apisec_user_plugin_{plugin_path.stem}"
    spec = importlib.util.spec_from_file_location(module_name, plugin_path)
    if spec is None or spec.loader is None:
        raise ImportError(f"Could not load plugin spec for {path}")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    plugin: Any = getattr(module, "PLUGIN", None)
    if plugin is None:
        plugin_cls = getattr(module, "Plugin", None)
        if plugin_cls is not None:
            plugin = plugin_cls()
    if plugin is None or not hasattr(plugin, "check"):
        raise AttributeError("plugin must expose PLUGIN or Plugin with check(result)")
    return plugin
