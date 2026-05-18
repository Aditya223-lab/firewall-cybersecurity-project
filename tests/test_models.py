"""Unit tests for the canonical rule model."""
from firewall_framework.core.models import (
    Action,
    Direction,
    PortRange,
    Protocol,
    Rule,
    RuleSet,
    parse_network,
)


def test_port_range_parsing():
    assert PortRange.parse("any").is_any
    assert PortRange.parse(443) == PortRange(443, 443)
    assert PortRange.parse("8000-8100") == PortRange(8000, 8100)
    assert PortRange.parse("80:90") == PortRange(80, 90)


def test_port_range_overlap_and_containment():
    a = PortRange(80, 90)
    b = PortRange(85, 95)
    c = PortRange(80, 100)
    assert a.overlaps(b)
    assert c.contains(a)
    assert not PortRange(1, 10).overlaps(PortRange(11, 20))


def test_parse_network_normalizes_bare_host():
    n = parse_network("10.0.0.5")
    assert str(n) == "10.0.0.5/32"


def test_action_parse_aliases():
    assert Action.parse("permit") == Action.ALLOW
    assert Action.parse("drop") == Action.DENY
    assert Action.parse("BLOCK") == Action.DENY


def test_rule_matches_packet():
    rule = Rule(
        name="web-in",
        action=Action.ALLOW,
        direction=Direction.INBOUND,
        protocol=Protocol.TCP,
        src=["any"],
        dst=["10.0.0.0/24"],
        dst_ports=[PortRange(443, 443)],
    )
    assert rule.matches_packet(Protocol.TCP, "8.8.8.8", "10.0.0.10", 443)
    assert not rule.matches_packet(Protocol.TCP, "8.8.8.8", "10.0.0.10", 80)
    assert not rule.matches_packet(Protocol.UDP, "8.8.8.8", "10.0.0.10", 443)


def test_rule_overlap_and_subset():
    broad = Rule(
        name="broad",
        action=Action.ALLOW,
        protocol=Protocol.TCP,
        src=["any"],
        dst=["10.0.0.0/16"],
        dst_ports=[PortRange(1, 65535)],
    )
    narrow = Rule(
        name="narrow",
        action=Action.ALLOW,
        protocol=Protocol.TCP,
        src=["1.2.3.0/24"],
        dst=["10.0.0.0/24"],
        dst_ports=[PortRange(443, 443)],
    )
    assert broad.overlaps(narrow)
    assert narrow.is_subset_of(broad)
    assert not broad.is_subset_of(narrow)


def test_ruleset_roundtrip():
    rs = RuleSet(name="t")
    rs.add(Rule(name="r1", action=Action.ALLOW))
    rs.add(Rule(name="r2", action=Action.DENY))
    data = rs.to_dict()
    again = RuleSet.from_dict(data)
    assert len(again) == 2
    assert again[0].name == "r1"
    assert again[1].action == Action.DENY
