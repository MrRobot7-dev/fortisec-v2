"""Auto-discovery for correlation rule plugins.

Same pattern as ``app.detection.registry`` but scoped to
``app.detection.correlation.rules``. Underscore-prefixed modules and
``base`` are skipped.
"""
from __future__ import annotations

import importlib
import pkgutil
from pathlib import Path

from app.detection.correlation.base import CorrelationRule


_registry: list[CorrelationRule] = []


def discover_correlation_rules() -> list[CorrelationRule]:
    """Walk ``correlation/rules/``, import each module, instantiate every
    concrete CorrelationRule subclass and add it to the registry."""
    global _registry
    _registry = []

    rules_dir = Path(__file__).parent / "rules"
    if not rules_dir.exists():
        return _registry

    for _, module_name, _ in pkgutil.iter_modules([str(rules_dir)]):
        if module_name == "base" or module_name.startswith("_"):
            continue

        module = importlib.import_module(
            f"app.detection.correlation.rules.{module_name}"
        )

        for attr_name in dir(module):
            attr = getattr(module, attr_name)
            if (
                isinstance(attr, type)
                and issubclass(attr, CorrelationRule)
                and attr is not CorrelationRule
            ):
                instance = attr()
                if instance.enabled:
                    _registry.append(instance)

    return _registry


def get_correlation_rules() -> list[CorrelationRule]:
    if not _registry:
        discover_correlation_rules()
    return _registry
