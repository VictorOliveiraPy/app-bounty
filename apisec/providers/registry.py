"""Provider discovery helpers."""
from __future__ import annotations

import importlib
import inspect
import pkgutil
from dataclasses import dataclass

from apisec.providers.base import Provider


@dataclass
class ProviderInfo:
    name: str
    class_path: str
    module: str


def discover_provider_classes(package: str = "apisec.providers") -> list[ProviderInfo]:
    pkg = importlib.import_module(package)
    out: list[ProviderInfo] = []
    for _, modname, ispkg in pkgutil.iter_modules(pkg.__path__):
        if ispkg or modname in {"base", "registry"}:
            continue
        module_name = f"{package}.{modname}"
        module = importlib.import_module(module_name)
        for _, obj in inspect.getmembers(module, inspect.isclass):
            if obj is Provider or not issubclass(obj, Provider):
                continue
            out.append(ProviderInfo(
                name=modname,
                class_path=f"{module_name}:{obj.__name__}",
                module=module_name,
            ))
    return sorted(out, key=lambda item: item.name)
