"""Risk analysis engine.

The risk engine assigns a 0-10 (CVSS-style) score to each rule based on a
set of heuristics that capture common firewall misconfigurations:

* allow-any-any                  - the textbook "permit ip any any" mistake.
* broad source / destination     - /8 or wider matched against permit rules.
* sensitive services exposed     - RDP, SSH, SMB, Telnet, RPC reachable from
                                   the Internet.
* plain-text protocols allowed   - HTTP, FTP, Telnet on inbound permits.
* missing logging                - permit rules that won't surface in SIEM.
* disabled rules in production   - drift / dead policy entries.
* stateless permits              - long-lived sessions through stateless rules.

Each rule's findings are aggregated into a final severity. The engine is
configurable: callers can extend `RuleHeuristic` to add custom checks.
"""
from __future__ import annotations

from dataclasses import asdict, dataclass, field
from enum import Enum
from typing import Callable, Dict, Iterable, List, Optional

from firewall_framework.core.models import (
    Action,
    Direction,
    PortRange,
    Protocol,
    Rule,
    RuleSet,
    Severity,
    parse_network,
    network_is_any,
)


class RiskCategory(str, Enum):
    EXPOSURE = "exposure"
    CRYPTO = "crypto"
    OBSERVABILITY = "observability"
    HYGIENE = "hygiene"
    SEGMENTATION = "segmentation"


SENSITIVE_PORTS = {
    22: ("ssh", RiskCategory.EXPOSURE),
    23: ("telnet", RiskCategory.CRYPTO),
    25: ("smtp", RiskCategory.EXPOSURE),
    53: ("dns", RiskCategory.EXPOSURE),
    135: ("msrpc", RiskCategory.EXPOSURE),
    137: ("netbios-ns", RiskCategory.EXPOSURE),
    138: ("netbios-dgm", RiskCategory.EXPOSURE),
    139: ("netbios-ssn", RiskCategory.EXPOSURE),
    389: ("ldap", RiskCategory.EXPOSURE),
    445: ("smb", RiskCategory.EXPOSURE),
    1433: ("mssql", RiskCategory.EXPOSURE),
    1521: ("oracle", RiskCategory.EXPOSURE),
    2049: ("nfs", RiskCategory.EXPOSURE),
    3306: ("mysql", RiskCategory.EXPOSURE),
    3389: ("rdp", RiskCategory.EXPOSURE),
    5432: ("postgres", RiskCategory.EXPOSURE),
    5900: ("vnc", RiskCategory.EXPOSURE),
    6379: ("redis", RiskCategory.EXPOSURE),
    9200: ("elasticsearch", RiskCategory.EXPOSURE),
    27017: ("mongodb", RiskCategory.EXPOSURE),
}

PLAIN_TEXT_PORTS = {21, 23, 80, 110, 143, 389, 1433, 3306}


@dataclass
class RiskFinding:
    """A single risk observation against a rule."""

    rule_id: str
    rule_name: str
    category: RiskCategory
    severity: Severity
    title: str
    detail: str
    recommendation: str

    def to_dict(self) -> dict:
        d = asdict(self)
        d["category"] = self.category.value
        d["severity"] = self.severity.value
        return d


# A heuristic returns zero or more findings for a given rule.
RuleHeuristic = Callable[[Rule], List[RiskFinding]]


class RiskEngine:
    """Rule-level risk evaluator with pluggable heuristics."""

    def __init__(self, extra_heuristics: Optional[List[RuleHeuristic]] = None) -> None:
        self._heuristics: List[RuleHeuristic] = [
            self._check_any_any,
            self._check_broad_source,
            self._check_broad_destination,
            self._check_sensitive_services,
            self._check_plain_text_allowed,
            self._check_missing_logging,
            self._check_disabled,
            self._check_stateless_permit,
        ]
        if extra_heuristics:
            self._heuristics.extend(extra_heuristics)

    # --------------------------------------------------------------- public

    def analyze_rule(self, rule: Rule) -> List[RiskFinding]:
        results: List[RiskFinding] = []
        for h in self._heuristics:
            results.extend(h(rule))
        return results

    def analyze(self, ruleset: RuleSet) -> Dict[str, List[RiskFinding]]:
        out: Dict[str, List[RiskFinding]] = {}
        for r in ruleset:
            findings = self.analyze_rule(r)
            if findings:
                out[r.rule_id] = findings
        return out

    @staticmethod
    def aggregate_score(findings: Iterable[RiskFinding]) -> float:
        """Combine per-rule findings into a 0-10 score (max of severities,
        nudged up by the count of distinct categories)."""
        findings = list(findings)
        if not findings:
            return 0.0
        max_score = max(f.severity.score for f in findings)
        distinct_cats = len({f.category for f in findings})
        bonus = min(distinct_cats - 1, 3) * 0.4
        return min(round(max_score + bonus, 2), 10.0)

    @staticmethod
    def overall_severity(score: float) -> Severity:
        if score >= 9:
            return Severity.CRITICAL
        if score >= 7:
            return Severity.HIGH
        if score >= 4:
            return Severity.MEDIUM
        if score > 0:
            return Severity.LOW
        return Severity.INFO

    # ----------------------------------------------------------- heuristics

    def _check_any_any(self, rule: Rule) -> List[RiskFinding]:
        if rule.action == Action.ALLOW and rule.is_any_any:
            return [
                RiskFinding(
                    rule_id=rule.rule_id,
                    rule_name=rule.name,
                    category=RiskCategory.EXPOSURE,
                    severity=Severity.CRITICAL,
                    title="permit any/any/any rule",
                    detail=(
                        "Rule allows traffic from any source to any destination "
                        "on any protocol. Equivalent to disabling the firewall "
                        "for the affected interface."
                    ),
                    recommendation=(
                        "Restrict to specific source / destination networks and "
                        "ports. Remove if added during troubleshooting."
                    ),
                )
            ]
        return []

    def _check_broad_source(self, rule: Rule) -> List[RiskFinding]:
        if rule.action != Action.ALLOW:
            return []
        for net in rule.src_networks():
            if network_is_any(net):
                if rule.direction == Direction.INBOUND:
                    return [
                        RiskFinding(
                            rule_id=rule.rule_id,
                            rule_name=rule.name,
                            category=RiskCategory.EXPOSURE,
                            severity=Severity.HIGH,
                            title="inbound permit from any source",
                            detail=(
                                "Allows traffic from the Internet (0.0.0.0/0). "
                                "Combine with sensitive services and this rule "
                                "exposes the asset to the public."
                            ),
                            recommendation=(
                                "Limit source to known partner ranges, VPN pools, "
                                "or an upstream WAF egress list."
                            ),
                        )
                    ]
            elif net.prefixlen < 16 and net.version == 4:
                return [
                    RiskFinding(
                        rule_id=rule.rule_id,
                        rule_name=rule.name,
                        category=RiskCategory.SEGMENTATION,
                        severity=Severity.MEDIUM,
                        title="overly broad source network",
                        detail=f"Source {net} is broader than /16.",
                        recommendation="Refine to the smallest network that satisfies the use-case.",
                    )
                ]
        return []

    def _check_broad_destination(self, rule: Rule) -> List[RiskFinding]:
        if rule.action != Action.ALLOW:
            return []
        for net in rule.dst_networks():
            if network_is_any(net) and rule.is_any_port:
                return [
                    RiskFinding(
                        rule_id=rule.rule_id,
                        rule_name=rule.name,
                        category=RiskCategory.SEGMENTATION,
                        severity=Severity.HIGH,
                        title="permit to any destination on any port",
                        detail="Destination and port are both unrestricted.",
                        recommendation="Pin destination to specific services or zones.",
                    )
                ]
        return []

    def _check_sensitive_services(self, rule: Rule) -> List[RiskFinding]:
        if rule.action != Action.ALLOW or rule.direction == Direction.OUTBOUND:
            return []
        if not rule.is_any_source:
            return []
        findings: List[RiskFinding] = []
        for port in rule.dst_ports:
            if port.is_any:
                continue
            for p, (name, cat) in SENSITIVE_PORTS.items():
                if port.start <= p <= port.end:
                    findings.append(
                        RiskFinding(
                            rule_id=rule.rule_id,
                            rule_name=rule.name,
                            category=cat,
                            severity=Severity.HIGH,
                            title=f"{name} exposed to the Internet",
                            detail=(
                                f"TCP/UDP port {p} ({name}) is reachable from "
                                "0.0.0.0/0. Common ransomware initial-access vector."
                            ),
                            recommendation=(
                                f"Tunnel {name} through a VPN, restrict to a "
                                "bastion host, or enforce MFA at an upstream proxy."
                            ),
                        )
                    )
        return findings

    def _check_plain_text_allowed(self, rule: Rule) -> List[RiskFinding]:
        if rule.action != Action.ALLOW:
            return []
        findings: List[RiskFinding] = []
        for port in rule.dst_ports:
            if port.is_any:
                continue
            for p in PLAIN_TEXT_PORTS:
                if port.start <= p <= port.end:
                    findings.append(
                        RiskFinding(
                            rule_id=rule.rule_id,
                            rule_name=rule.name,
                            category=RiskCategory.CRYPTO,
                            severity=Severity.MEDIUM,
                            title=f"plain-text protocol on port {p}",
                            detail=(
                                "Plain-text protocol detected. Traffic is "
                                "vulnerable to passive interception."
                            ),
                            recommendation=(
                                "Migrate to the encrypted equivalent "
                                "(HTTPS / SFTP / SSH / LDAPS / TLS) and block the old port."
                            ),
                        )
                    )
        return findings

    def _check_missing_logging(self, rule: Rule) -> List[RiskFinding]:
        if rule.action == Action.ALLOW and not rule.logging:
            return [
                RiskFinding(
                    rule_id=rule.rule_id,
                    rule_name=rule.name,
                    category=RiskCategory.OBSERVABILITY,
                    severity=Severity.LOW,
                    title="permit rule has no logging",
                    detail="Connections through this rule will not be visible to the SIEM.",
                    recommendation="Enable logging for forensic & detection coverage.",
                )
            ]
        return []

    def _check_disabled(self, rule: Rule) -> List[RiskFinding]:
        if not rule.enabled:
            return [
                RiskFinding(
                    rule_id=rule.rule_id,
                    rule_name=rule.name,
                    category=RiskCategory.HYGIENE,
                    severity=Severity.INFO,
                    title="disabled rule retained",
                    detail="Disabled rules accumulate and complicate audits.",
                    recommendation="Remove if obsolete, or document why it is retained.",
                )
            ]
        return []

    def _check_stateless_permit(self, rule: Rule) -> List[RiskFinding]:
        if rule.action == Action.ALLOW and not rule.stateful:
            return [
                RiskFinding(
                    rule_id=rule.rule_id,
                    rule_name=rule.name,
                    category=RiskCategory.HYGIENE,
                    severity=Severity.MEDIUM,
                    title="stateless permit rule",
                    detail=(
                        "Stateless rules require matching reverse-traffic rules "
                        "and are typically a sign of legacy configuration."
                    ),
                    recommendation="Convert to a stateful rule unless an ASIC fast-path requires stateless.",
                )
            ]
        return []
