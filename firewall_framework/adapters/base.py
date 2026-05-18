"""Abstract base class shared by all vendor adapters."""
from __future__ import annotations

from abc import ABC, abstractmethod

from firewall_framework.core.models import RuleSet


class FirewallAdapter(ABC):
    """Adapter contract.

    Subclasses must implement `parse` (vendor text -> RuleSet) and
    `generate` (RuleSet -> vendor text). `platform` is the canonical short
    name used by the registry.
    """

    platform: str = "generic"

    @abstractmethod
    def parse(self, text: str) -> RuleSet:
        """Parse vendor-native configuration into a normalized RuleSet."""

    @abstractmethod
    def generate(self, ruleset: RuleSet) -> str:
        """Render a normalized RuleSet into vendor-native syntax."""

    # ------------------------------------------------------------- helpers

    def _new_ruleset(self, name: str = "imported") -> RuleSet:
        return RuleSet(name=name, platform=self.platform)
