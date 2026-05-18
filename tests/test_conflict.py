"""Conflict engine tests covering each anomaly class."""
from firewall_framework.core.conflict import ConflictEngine, ConflictType
from firewall_framework.core.models import (
    Action,
    Direction,
    PortRange,
    Protocol,
    Rule,
    RuleSet,
)


def _rule(name, action, src="any", dst="any", port=None):
    return Rule(
        name=name,
        action=action,
        direction=Direction.INBOUND,
        protocol=Protocol.TCP,
        src=[src],
        dst=[dst],
        dst_ports=[PortRange.parse(port) if port else PortRange.any()],
    )


def test_shadowing_detected():
    rs = RuleSet()
    rs.add(_rule("broad-allow", Action.ALLOW, dst="10.0.0.0/16"))
    rs.add(_rule("narrow-deny", Action.DENY, dst="10.0.0.0/24"))
    conflicts = ConflictEngine().analyze(rs)
    assert any(c.type == ConflictType.SHADOWING for c in conflicts)


def test_redundancy_detected():
    rs = RuleSet()
    rs.add(_rule("a", Action.ALLOW, dst="10.0.0.0/24", port=443))
    rs.add(_rule("b", Action.ALLOW, dst="10.0.0.0/24", port=443))
    conflicts = ConflictEngine().analyze(rs)
    assert any(c.type == ConflictType.REDUNDANCY for c in conflicts)


def test_contradiction_detected():
    rs = RuleSet()
    rs.add(_rule("allow", Action.ALLOW, dst="10.0.0.0/24", port=443))
    rs.add(_rule("deny", Action.DENY, dst="10.0.0.0/24", port=443))
    conflicts = ConflictEngine().analyze(rs)
    assert any(c.type == ConflictType.CONTRADICTION for c in conflicts)


def test_no_conflict_for_disjoint_rules():
    rs = RuleSet()
    rs.add(_rule("a", Action.ALLOW, dst="10.0.0.0/24", port=80))
    rs.add(_rule("b", Action.ALLOW, dst="10.0.1.0/24", port=443))
    assert ConflictEngine().analyze(rs) == []
