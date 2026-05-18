# Usage guide

## Audit a vendor configuration

```bash
# iptables
iptables-save > current.rules
efmf audit --platform iptables --input current.rules \
    --report-html audit.html --report-json audit.json

# Cisco ASA
efmf audit --platform asa --input asa.cfg --report-html asa.html

# pfSense XML backup
efmf audit --platform pfsense --input config.xml --report-html pf.html

# FortiGate
efmf audit --platform fortigate --input forti.conf --report-html forti.html
```

## Convert between vendors

```bash
efmf convert --from pfsense --to fortigate \
    --input config.xml --output fortigate.conf

efmf convert --from asa --to iptables \
    --input asa.cfg --output rules.v4
```

Conversion goes through the canonical model, so anything semantically
expressible on both sides will round-trip cleanly.

## Validate a canonical rule set

```bash
efmf validate examples/sample_rules.yaml
```

## Start the REST API

```bash
efmf serve --host 0.0.0.0 --port 8080
```

Sample request:

```bash
curl -X POST http://localhost:8080/api/v1/audit \
     -H 'Content-Type: application/json' \
     -d @examples/sample_policy.json
```

## CI integration

The CLI exits non-zero when `--fail-on` is set and the overall risk score
meets the threshold:

```bash
efmf audit --platform iptables --input current.rules \
    --report-json audit.json --fail-on high
```

Use this in a pre-merge GitHub Actions step to block changes that regress the
firewall posture.

## Library usage

```python
from firewall_framework import RuleSet, AuditEngine
from firewall_framework.adapters import get_adapter

text = open("current.rules").read()
rs = get_adapter("iptables").parse(text)
report = AuditEngine().run(rs)

print(f"Score: {report.overall_score}/10 ({report.overall_severity.value})")
for rs_ in report.rule_scores:
    if rs_.score >= 7:
        print(rs_.rule_name, rs_.score, [f.title for f in rs_.findings])
```
