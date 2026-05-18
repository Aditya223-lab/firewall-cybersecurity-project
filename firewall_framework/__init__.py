"""Enterprise Firewall Management Framework (EFMF).

A vendor-neutral toolkit for normalizing, analyzing, and generating firewall
rules across iptables, pfSense, FortiGate, and Cisco ASA platforms.
"""

__version__ = "1.0.0"
__author__ = "EFMF Maintainers"
__license__ = "MIT"

from firewall_framework.core.models import (
    Action,
    Direction,
    Protocol,
    Rule,
    RuleSet,
    Severity,
)
from firewall_framework.core.conflict import ConflictEngine, ConflictType
from firewall_framework.core.risk import RiskEngine, RiskCategory
from firewall_framework.core.audit import AuditEngine, AuditReport

__all__ = [
    "__version__",
    "Action",
    "Direction",
    "Protocol",
    "Rule",
    "RuleSet",
    "Severity",
    "ConflictEngine",
    "ConflictType",
    "RiskEngine",
    "RiskCategory",
    "AuditEngine",
    "AuditReport",
]
