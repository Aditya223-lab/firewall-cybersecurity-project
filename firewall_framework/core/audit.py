"""Audit orchestrator.

The `AuditEngine` brings the conflict and risk engines together, evaluates a
rule set against a small library of best-practice checks, and produces an
`AuditReport` suitable for serialization (JSON) or rendering (HTML).
"""
from __future__ import annotations

from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from typing import Dict, List, Optional

from firewall_framework.core.conflict import Conflict, ConflictEngine
from firewall_framework.core.models import Rule, RuleSet, Severity
from firewall_framework.core.risk import RiskEngine, RiskFinding


@dataclass
class ComplianceFinding:
    """A single compliance / best-practice observation."""

    control: str             # e.g. "CIS-FW-1.2"
    title: str
    severity: Severity
    detail: str
    affected_rule_ids: List[str] = field(default_factory=list)

    def to_dict(self) -> dict:
        d = asdict(self)
        d["severity"] = self.severity.value
        return d


@dataclass
class RuleScore:
    """Per-rule output of the audit pipeline."""

    rule_id: str
    rule_name: str
    score: float
    severity: Severity
    findings: List[RiskFinding] = field(default_factory=list)

    def to_dict(self) -> dict:
        return {
            "rule_id": self.rule_id,
            "rule_name": self.rule_name,
            "score": self.score,
            "severity": self.severity.value,
            "findings": [f.to_dict() for f in self.findings],
        }


@dataclass
class AuditReport:
    """The fully aggregated audit output."""

    generated_at: str
    framework_version: str
    ruleset_name: str
    platform: str
    rule_count: int
    enabled_count: int
    overall_score: float
    overall_severity: Severity
    rule_scores: List[RuleScore]
    conflicts: List[Conflict]
    compliance: List[ComplianceFinding]
    metadata: dict = field(default_factory=dict)

    def to_dict(self) -> dict:
        return {
            "generated_at": self.generated_at,
            "framework_version": self.framework_version,
            "ruleset_name": self.ruleset_name,
            "platform": self.platform,
            "rule_count": self.rule_count,
            "enabled_count": self.enabled_count,
            "overall_score": self.overall_score,
            "overall_severity": self.overall_severity.value,
            "rule_scores": [rs.to_dict() for rs in self.rule_scores],
            "conflicts": [c.to_dict() for c in self.conflicts],
            "compliance": [c.to_dict() for c in self.compliance],
            "metadata": self.metadata,
            "summary": self.summary(),
        }

    def summary(self) -> dict:
        risky = [rs for rs in self.rule_scores if rs.score >= 7]
        return {
            "high_risk_rule_count": len(risky),
            "conflict_count": len(self.conflicts),
            "compliance_failure_count": len(self.compliance),
            "by_conflict_type": ConflictEngine.summarize(self.conflicts),
            "top_findings": [
                {
                    "rule_name": rs.rule_name,
                    "score": rs.score,
                    "severity": rs.severity.value,
                }
                for rs in sorted(self.rule_scores, key=lambda r: -r.score)[:10]
            ],
        }


class AuditEngine:
    """Glue layer combining risk + conflict + compliance evaluation."""

    def __init__(
        self,
        risk: Optional[RiskEngine] = None,
        conflicts: Optional[ConflictEngine] = None,
    ) -> None:
        from firewall_framework import __version__ as _v
        self._version = _v
        self.risk = risk or RiskEngine()
        self.conflicts = conflicts or ConflictEngine()

    # ----------------------------------------------------------------- run

    def run(self, ruleset: RuleSet) -> AuditReport:
        # --- per-rule risk
        rule_scores: List[RuleScore] = []
        for rule in ruleset:
            findings = self.risk.analyze_rule(rule)
            score = RiskEngine.aggregate_score(findings)
            rule_scores.append(
                RuleScore(
                    rule_id=rule.rule_id,
                    rule_name=rule.name,
                    score=score,
                    severity=RiskEngine.overall_severity(score),
                    findings=findings,
                )
            )

        # --- conflict analysis
        conflicts = self.conflicts.analyze(ruleset)

        # --- compliance checks
        compliance = self._evaluate_compliance(ruleset, conflicts)

        # --- overall score = 0.6 worst-rule + 0.4 mean
        worst = max((rs.score for rs in rule_scores), default=0.0)
        mean = (
            sum(rs.score for rs in rule_scores) / len(rule_scores)
            if rule_scores
            else 0.0
        )
        overall = round(0.6 * worst + 0.4 * mean, 2)

        return AuditReport(
            generated_at=datetime.now(timezone.utc).isoformat(),
            framework_version=self._version,
            ruleset_name=ruleset.name,
            platform=ruleset.platform,
            rule_count=len(ruleset.rules),
            enabled_count=len(ruleset.enabled_rules()),
            overall_score=overall,
            overall_severity=RiskEngine.overall_severity(overall),
            rule_scores=rule_scores,
            conflicts=conflicts,
            compliance=compliance,
            metadata=dict(ruleset.metadata),
        )

    # --------------------------------------------------------- compliance

    def _evaluate_compliance(
        self,
        ruleset: RuleSet,
        conflicts: List[Conflict],
    ) -> List[ComplianceFinding]:
        out: List[ComplianceFinding] = []

        # CIS-FW-1.1 - default deny posture
        last = ruleset.rules[-1] if ruleset.rules else None
        if last and last.action.value == "allow" and last.is_any_any:
            out.append(
                ComplianceFinding(
                    control="CIS-FW-1.1",
                    title="Missing explicit default-deny",
                    severity=Severity.HIGH,
                    detail=(
                        "The final rule in the ruleset is a permissive catch-all. "
                        "Best practice is an explicit deny-any rule at the end."
                    ),
                    affected_rule_ids=[last.rule_id],
                )
            )

        # CIS-FW-1.2 - all permit rules log
        unlogged = [r for r in ruleset if r.action.value == "allow" and not r.logging]
        if unlogged:
            out.append(
                ComplianceFinding(
                    control="CIS-FW-1.2",
                    title="Permit rules without logging",
                    severity=Severity.MEDIUM,
                    detail=f"{len(unlogged)} permit rules have logging disabled.",
                    affected_rule_ids=[r.rule_id for r in unlogged],
                )
            )

        # NIST-800-41 - no shadowed rules
        shadowed = [c for c in conflicts if c.type.value == "shadowing"]
        if shadowed:
            out.append(
                ComplianceFinding(
                    control="NIST-800-41",
                    title="Shadowed rules detected",
                    severity=Severity.HIGH,
                    detail=f"{len(shadowed)} rules are unreachable due to shadowing.",
                    affected_rule_ids=[c.rule_b for c in shadowed],
                )
            )

        # PCI-DSS 1.2.1 - restrict inbound and outbound to that which is necessary
        any_any = [r for r in ruleset if r.action.value == "allow" and r.is_any_any]
        if any_any:
            out.append(
                ComplianceFinding(
                    control="PCI-DSS-1.2.1",
                    title="any/any permit rules present",
                    severity=Severity.CRITICAL,
                    detail=(
                        "PCI-DSS requires inbound and outbound traffic to be "
                        "restricted to that which is necessary for the cardholder "
                        "data environment."
                    ),
                    affected_rule_ids=[r.rule_id for r in any_any],
                )
            )

        # Hygiene - disabled rules retained
        disabled = ruleset.disabled_rules()
        if disabled:
            out.append(
                ComplianceFinding(
                    control="EFMF-HYG-01",
                    title="Disabled rules retained",
                    severity=Severity.LOW,
                    detail=f"{len(disabled)} disabled rules present. Consider removing.",
                    affected_rule_ids=[r.rule_id for r in disabled],
                )
            )

        return out
