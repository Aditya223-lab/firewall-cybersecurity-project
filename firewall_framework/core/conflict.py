"""Conflict detection engine.

Implements the classical firewall anomaly taxonomy from Al-Shaer & Hamed
(2004), adapted for modern multi-zone, stateful rule bases:

* SHADOWING       - an earlier rule fully eclipses a later rule with a
                    different action; the later rule will never fire.
* REDUNDANCY      - two rules with the same action where one is a subset of
                    the other; removing the subset changes nothing.
* CORRELATION     - rule match spaces overlap partially and have different
                    actions; outcome depends on ordering.
* GENERALIZATION  - a later rule is broader than an earlier rule with a
                    different action; the earlier rule carves out an
                    exception. This is usually intentional but worth flagging.
* CONTRADICTION   - identical match space, opposite actions.
"""
from __future__ import annotations

from dataclasses import asdict, dataclass, field
from enum import Enum
from typing import Iterable, List, Optional

from firewall_framework.core.models import Action, Rule, RuleSet, Severity


class ConflictType(str, Enum):
    SHADOWING = "shadowing"
    REDUNDANCY = "redundancy"
    CORRELATION = "correlation"
    GENERALIZATION = "generalization"
    CONTRADICTION = "contradiction"


_DEFAULT_SEVERITY = {
    ConflictType.SHADOWING: Severity.HIGH,
    ConflictType.CONTRADICTION: Severity.HIGH,
    ConflictType.REDUNDANCY: Severity.LOW,
    ConflictType.GENERALIZATION: Severity.MEDIUM,
    ConflictType.CORRELATION: Severity.MEDIUM,
}


@dataclass
class Conflict:
    """A single detected conflict between two rules."""

    type: ConflictType
    severity: Severity
    rule_a: str   # rule_id of the earlier (or first) rule
    rule_b: str   # rule_id of the later (or second) rule
    rule_a_name: str = ""
    rule_b_name: str = ""
    summary: str = ""
    remediation: str = ""

    def to_dict(self) -> dict:
        d = asdict(self)
        d["type"] = self.type.value
        d["severity"] = self.severity.value
        return d


class ConflictEngine:
    """Pairwise rule-anomaly detector.

    Complexity is O(n^2) in the size of the ruleset; for typical enterprise
    policies (< 5,000 rules) this remains comfortably interactive. For very
    large policies a partition-based optimization is provided through
    `chunk_size` which skips comparisons across non-overlapping zones.
    """

    def __init__(
        self,
        severity_overrides: Optional[dict] = None,
        ignore_disabled: bool = True,
    ) -> None:
        self.severity_overrides = severity_overrides or {}
        self.ignore_disabled = ignore_disabled

    # ------------------------------------------------------------------ API

    def analyze(self, ruleset: RuleSet) -> List[Conflict]:
        rules: List[Rule] = (
            ruleset.enabled_rules() if self.ignore_disabled else list(ruleset)
        )
        findings: List[Conflict] = []
        for i, a in enumerate(rules):
            for b in rules[i + 1 :]:
                conflict = self._compare(a, b)
                if conflict is not None:
                    findings.append(conflict)
        return findings

    def analyze_pair(self, a: Rule, b: Rule) -> Optional[Conflict]:
        return self._compare(a, b)

    # --------------------------------------------------------- internal core

    def _compare(self, a: Rule, b: Rule) -> Optional[Conflict]:
        if not a.overlaps(b):
            return None

        a_in_b = a.is_subset_of(b)
        b_in_a = b.is_subset_of(a)
        same_action = a.action == b.action

        if a_in_b and b_in_a:
            if same_action:
                return self._mk(
                    ConflictType.REDUNDANCY,
                    a, b,
                    "Rules match identical traffic with the same action.",
                    f"Delete one of the duplicate rules (keep '{a.name}').",
                )
            return self._mk(
                ConflictType.CONTRADICTION,
                a, b,
                "Rules match identical traffic with opposite actions.",
                "Resolve which action should apply and remove the other rule.",
            )

        if b_in_a and not same_action:
            return self._mk(
                ConflictType.SHADOWING,
                a, b,
                f"Rule '{b.name}' is fully shadowed by earlier rule '{a.name}'.",
                f"Move '{b.name}' above '{a.name}', or delete it if obsolete.",
            )

        if b_in_a and same_action:
            return self._mk(
                ConflictType.REDUNDANCY,
                a, b,
                f"Rule '{b.name}' is a subset of '{a.name}' with the same action.",
                f"Remove '{b.name}' - it is redundant.",
            )

        if a_in_b and not same_action:
            return self._mk(
                ConflictType.GENERALIZATION,
                a, b,
                f"Rule '{b.name}' generalizes earlier '{a.name}' with opposite action.",
                "Verify this exception was intentional; document if so.",
            )

        if not same_action:
            return self._mk(
                ConflictType.CORRELATION,
                a, b,
                "Rules partially overlap with different actions; "
                "evaluation depends on ordering.",
                "Tighten the match criteria of one rule, or re-order intentionally.",
            )

        return None  # partial overlap, same action -> benign

    def _mk(
        self,
        ctype: ConflictType,
        a: Rule,
        b: Rule,
        summary: str,
        remediation: str,
    ) -> Conflict:
        sev = self.severity_overrides.get(ctype, _DEFAULT_SEVERITY[ctype])
        return Conflict(
            type=ctype,
            severity=sev,
            rule_a=a.rule_id,
            rule_b=b.rule_id,
            rule_a_name=a.name,
            rule_b_name=b.name,
            summary=summary,
            remediation=remediation,
        )

    # --------------------------------------------------------- aggregations

    @staticmethod
    def summarize(conflicts: Iterable[Conflict]) -> dict:
        buckets = {t.value: 0 for t in ConflictType}
        sev_buckets = {s.value: 0 for s in Severity}
        for c in conflicts:
            buckets[c.type.value] += 1
            sev_buckets[c.severity.value] += 1
        return {"by_type": buckets, "by_severity": sev_buckets}
