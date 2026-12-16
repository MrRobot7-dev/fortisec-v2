# Auto-discovers all rule plugins in the rules/ directory.
# At startup, scans for classes inheriting DetectionRule,
# instantiates them, and stores them in a list.

import importlib
import pkgutil
from pathlib import Path
from app.detection.rules.base import DetectionRule

_registry: list[DetectionRule] = []


def discover_rules() -> list[DetectionRule]:
    """
    Scan detection/rules/ directory, import every module,
    find classes that inherit from DetectionRule, instantiate them.
    """
    global _registry
    _registry = []

    rules_dir = Path(__file__).parent / "rules"
    for _, module_name, _ in pkgutil.iter_modules([str(rules_dir)]):
        if module_name == "base" or module_name.startswith("_"):
            continue

        module = importlib.import_module(f"app.detection.rules.{module_name}")

        for attr_name in dir(module):
            attr = getattr(module, attr_name)
            if (
                isinstance(attr, type)
                and issubclass(attr, DetectionRule)
                and attr is not DetectionRule
            ):
                instance = attr()
                if instance.enabled:
                    _registry.append(instance)

    return _registry


def get_rules() -> list[DetectionRule]:
    """Get the current list of registered rules."""
    if not _registry:
        discover_rules()
    return _registry
