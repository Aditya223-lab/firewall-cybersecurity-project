"""Risk engine tests."""
from firewall_framework.core.models import (
    Action,
    Direction,
    PortRange,
    Protocol,
    Rule,
    RuleSet,
)
from firewall_framework.core.risk import RiskEngine, RiskCategory


def test_any_any_rule_is_critical():
    rule = Rule(
        name="bad",
        action=Action.ALLOW,
        direction=Direction.INBOUND,
        protocol=Protocol.ANY,
        src=["any"],
        dst=["any"],
        dst_ports=[PortRange.any()],
        logging=False,
    )
    findings = RiskEngine().analyze_rule(rule)
    titles = [f.title for f in findings]
    assert any("any/any" in t for t in titles)
    assert RiskEngine.aggregate_score(findings) >= 9


def test_ssh_from_internet_flagged():
    rule = Rule(
        name="ssh-open",
        action=Action.ALLOW,
        direction=Direction.INBOUND,
        protocol=Protocol.TCP,
        src=["any"],
        dst=["10.0.0.5"],
        dst_ports=[PortRange(22, 22)],
    )
    findings = RiskEngine().analyze_rule(rule)
    assert any(f.category == RiskCategory.EXPOSURE for f in findings)


def test_clean_internal_rule_is_low():
    rule = Rule(
        name="internal",
        action=Action.ALLOW,
        direction=Direction.OUTBOUND,
        protocol=Protocol.TCP,
        src=["10.0.0.0/24"],
        dst=["10.0.1.0/24"],
        dst_ports=[PortRange(443, 443)],
        logging=True,
    )
    findings = RiskEngine().analyze_rule(rule)
    score = RiskEngine.aggregate_score(findings)
    assert score < 5
