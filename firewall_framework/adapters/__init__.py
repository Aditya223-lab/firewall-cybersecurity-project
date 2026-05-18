"""Vendor adapter registry.

Each adapter inherits from `FirewallAdapter` and provides:
    * parse(text)    - normalize vendor syntax -> RuleSet
    * generate(rs)   - render a RuleSet -> vendor syntax
"""
from typing import Dict, Type

from firewall_framework.adapters.base import FirewallAdapter
from firewall_framework.adapters.iptables import IptablesAdapter
from firewall_framework.adapters.pfsense import PfSenseAdapter
from firewall_framework.adapters.fortigate import FortiGateAdapter
from firewall_framework.adapters.cisco_asa import CiscoASAAdapter


REGISTRY: Dict[str, Type[FirewallAdapter]] = {
    "iptables": IptablesAdapter,
    "pfsense": PfSenseAdapter,
    "fortigate": FortiGateAdapter,
    "cisco_asa": CiscoASAAdapter,
    "asa": CiscoASAAdapter,
}


def get_adapter(platform: str) -> FirewallAdapter:
    """Return an instantiated adapter for the requested platform."""
    key = platform.lower().strip()
    if key not in REGISTRY:
        raise ValueError(
            f"unknown platform: {platform!r}. "
            f"supported: {sorted(set(REGISTRY))}"
        )
    return REGISTRY[key]()


__all__ = [
    "FirewallAdapter",
    "IptablesAdapter",
    "PfSenseAdapter",
    "FortiGateAdapter",
    "CiscoASAAdapter",
    "REGISTRY",
    "get_adapter",
]
