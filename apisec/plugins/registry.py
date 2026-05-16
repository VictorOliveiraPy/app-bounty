"""Plugin discovery.

Imports every module under the given package, collects modules that expose
a top-level `SPEC` (TestSpec) attribute, and returns them sorted by test_id.

This is the entire registration mechanism — there is no manifest, no
decorator, no entry-point declaration. Drop a file with a SPEC into the
provider's plugins directory and it shows up.
"""
import importlib
import pkgutil
from dataclasses import dataclass, field
from typing import Optional

from apisec.exceptions import PluginLoadError
from apisec.plugins.base import TestSpec


@dataclass
class PluginDiscoveryResult:
    specs: list[TestSpec] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)


def discover_plugins(package: str, *, strict: bool = False) -> list[TestSpec]:
    return discover_plugins_with_errors(package, strict=strict).specs


def discover_plugins_with_errors(package: str, *, strict: bool = False) -> PluginDiscoveryResult:
    try:
        pkg = importlib.import_module(package)
    except Exception as exc:
        message = f"Could not import plugin package {package}: {exc}"
        if strict:
            raise PluginLoadError(message) from exc
        return PluginDiscoveryResult(errors=[message])

    specs: list[TestSpec] = []
    errors: list[str] = []
    for _, modname, _ in pkgutil.iter_modules(pkg.__path__):
        full = f"{package}.{modname}"
        try:
            mod = importlib.import_module(full)
        except Exception as exc:
            message = f"Could not import plugin module {full}: {exc}"
            if strict:
                raise PluginLoadError(message) from exc
            errors.append(message)
            continue
        spec = getattr(mod, "SPEC", None)
        if isinstance(spec, TestSpec):
            specs.append(spec)
        elif spec is not None:
            message = f"{full}.SPEC is not a TestSpec"
            if strict:
                raise PluginLoadError(message)
            errors.append(message)
    return PluginDiscoveryResult(
        specs=sorted(specs, key=lambda s: s.test_id),
        errors=errors,
    )


def get_plugin(plugins: list[TestSpec], test_id: str) -> Optional[TestSpec]:
    for s in plugins:
        if s.test_id == test_id:
            return s
    return None
