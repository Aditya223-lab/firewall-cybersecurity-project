# EFMF Architecture

## High-level layering

```
+--------------------------------------------------------------+
|                         CLI / REST API                       |
|              (firewall_framework.cli, .api)                  |
+----------------------------|---------------------------------+
                             v
+--------------------------------------------------------------+
|                       Audit engine                           |
|         (core.audit.AuditEngine orchestrates below)          |
+-------------+---------------+--------------------+-----------+
              |               |                    |
              v               v                    v
   +------------------+ +------------------+ +-------------------+
   | Conflict engine  | | Risk engine      | | Compliance checks |
   | (core.conflict)  | | (core.risk)      | | (CIS / NIST / PCI)|
   +------------------+ +------------------+ +-------------------+
              \               |                    /
               \              v                   /
                +-----------------------------+
                |     Canonical rule model    |
                |        (core.models)        |
                +-----------------------------+
                              ^
                              |
       +----------+-----------+----------+------------+
       |          |                      |            |
  +----------+ +---------+ +-----------+ +-----------+
  | iptables | | pfSense | | FortiGate | | Cisco ASA |
  | adapter  | | adapter | | adapter   | | adapter   |
  +----------+ +---------+ +-----------+ +-----------+
```

## Design principles

1. **One canonical model, many adapters.** All analysis runs against
   `core.models.Rule` / `RuleSet`. Adapters are pure parse / generate codecs;
   they never reach into the analysis engines.
2. **Pure-functional engines.** The conflict and risk engines are stateless,
   so they are trivially unit-testable and thread-safe.
3. **Heuristics are pluggable.** The risk engine accepts
   `extra_heuristics=[...]`, letting downstream teams add organization-specific
   checks (e.g., "permit rules touching the PCI zone must be logged").
4. **Reports are renderers, not analyzers.** They consume `AuditReport` and
   never recompute findings, so JSON and HTML reports are guaranteed to agree.

## Extending: adding a new adapter

1. Subclass `firewall_framework.adapters.base.FirewallAdapter`.
2. Implement `parse(text) -> RuleSet` and `generate(ruleset) -> str`.
3. Register the class in `firewall_framework.adapters.__init__.REGISTRY`.
4. Add a round-trip test in `tests/test_adapters.py`.

## Extending: adding a new risk heuristic

```python
from firewall_framework.core.risk import RiskEngine, RiskFinding, RiskCategory
from firewall_framework.core.models import Severity

def check_pci_zone(rule):
    if "pci" in rule.tags and rule.action.value == "allow" and not rule.logging:
        return [RiskFinding(
            rule_id=rule.rule_id, rule_name=rule.name,
            category=RiskCategory.OBSERVABILITY, severity=Severity.HIGH,
            title="PCI permit without logging",
            detail="PCI-DSS 10.2 requires all access events to be logged.",
            recommendation="Enable logging on this rule.",
        )]
    return []

engine = RiskEngine(extra_heuristics=[check_pci_zone])
```

## Performance notes

The conflict engine is O(n^2) over enabled rules; in practice an audit of
~3,000 rules completes in under 2 seconds on a modern laptop. For very large
estates the recommended approach is to partition rules by `src_zone` /
`dst_zone` and run the engine per partition, then merge the findings.
