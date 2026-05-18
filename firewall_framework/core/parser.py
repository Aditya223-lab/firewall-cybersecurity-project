"""High-level parser entry point.

Loads YAML or JSON policy files into a `RuleSet`. Vendor-native formats are
handled by their respective adapter classes; this module is the glue used by
the CLI and API for the framework's own canonical representation.
"""
from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import yaml

from firewall_framework.core.models import RuleSet


def load_ruleset(path: str) -> RuleSet:
    """Load a YAML or JSON RuleSet from disk."""
    p = Path(path)
    if not p.exists():
        raise FileNotFoundError(p)
    text = p.read_text(encoding="utf-8")
    data = _decode(text, p.suffix.lower())
    return RuleSet.from_dict(data)


def save_ruleset(ruleset: RuleSet, path: str) -> None:
    p = Path(path)
    p.parent.mkdir(parents=True, exist_ok=True)
    if p.suffix.lower() in (".yaml", ".yml"):
        p.write_text(
            yaml.safe_dump(ruleset.to_dict(), sort_keys=False),
            encoding="utf-8",
        )
    else:
        p.write_text(ruleset.to_json(), encoding="utf-8")


def _decode(text: str, suffix: str) -> Any:
    if suffix in (".yaml", ".yml"):
        return yaml.safe_load(text)
    if suffix == ".json":
        return json.loads(text)
    # try both as a fallback
    try:
        return json.loads(text)
    except json.JSONDecodeError:
        return yaml.safe_load(text)
