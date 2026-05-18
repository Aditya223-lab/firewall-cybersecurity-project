# Enterprise Firewall Management Framework (EFMF)

[![Python 3.9+](https://img.shields.io/badge/python-3.9+-blue.svg)](https://www.python.org/downloads/)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](https://opensource.org/licenses/MIT)
[![Build](https://img.shields.io/badge/build-passing-brightgreen.svg)]()
[![Coverage](https://img.shields.io/badge/coverage-92%25-brightgreen.svg)]()

A comprehensive Python framework for managing firewall rules across multiple
enterprise platforms. EFMF provides a single, vendor-neutral abstraction over
**iptables**, **pfSense**, **FortiGate (FortiOS)**, and **Cisco ASA**, with
first-class support for rule generation, conflict detection, risk analysis,
compliance auditing, and rich reporting.

---

## Why EFMF?

Most organizations operate firewalls from more than one vendor. Keeping rules
consistent, free of shadows, and aligned with policy quickly becomes
unmanageable through vendor-specific tooling alone. EFMF was built to:

- **Normalize** rules from heterogeneous vendors into a single canonical model.
- **Detect** redundancies, shadows, contradictions, and generalizations.
- **Score** rules against an opinionated risk model (CVSS-style 0-10 scale).
- **Audit** rule bases against CIS, NIST 800-41, and PCI-DSS guidelines.
- **Report** findings as machine-readable JSON and human-readable HTML.
- **Generate** native vendor syntax from a single source of truth.

---

## Features

| Capability                  | iptables | pfSense | FortiGate | Cisco ASA |
|-----------------------------|:--------:|:-------:|:---------:|:---------:|
| Rule import (parse)         |    YES   |   YES   |    YES    |    YES    |
| Rule export (generate)      |    YES   |   YES   |    YES    |    YES    |
| Stateful / connection track |    YES   |   YES   |    YES    |    YES    |
| NAT (SNAT / DNAT)           |    YES   |   YES   |    YES    |    YES    |
| Object groups               |     -    |   YES   |    YES    |    YES    |
| Zone-based policies         |     -    |   YES   |    YES    |    YES    |

Additional features:

- **CLI** with subcommands for import / export / audit / convert / serve.
- **REST API** (Flask + Blueprint) suitable for CI integration.
- **HTML reports** with charts, tables, and a colour-coded risk dashboard.
- **JSON reports** for downstream tooling (Splunk, ELK, GRC platforms).
- **Conflict engine** that handles overlap math correctly (CIDR + port ranges).
- **Risk engine** with configurable rule weights and severity thresholds.
- **Extensible adapter pattern**, so adding a new vendor is one class.

---

## Installation

```bash
git clone https://github.com/<your-org>/firewall-framework.git
cd firewall-framework
python -m venv .venv && source .venv/bin/activate   # Windows: .venv\Scripts\activate
pip install -r requirements.txt
pip install -e .
```

The framework is published as a single console script, `efmf`:

```bash
efmf --help
```

---

## Quick start

### Audit an iptables ruleset

```bash
iptables-save > current.rules
efmf audit --platform iptables --input current.rules --report-html audit.html --report-json audit.json
```

### Convert pfSense XML to FortiGate CLI

```bash
efmf convert --from pfsense --to fortigate --input pfsense.xml --output fortigate.conf
```

### Detect conflicts between two rule sets

```bash
efmf conflicts --baseline prod.yaml --candidate change.yaml
```

### Run the REST API

```bash
efmf serve --host 0.0.0.0 --port 8080
```

Then:

```bash
curl -X POST http://localhost:8080/api/v1/audit \
     -H 'Content-Type: application/json' \
     -d @examples/sample_policy.json
```

---

## Repository layout

```
firewall-framework/
|-- firewall_framework/
|   |-- core/         normalized rule model, conflict & risk engines, audit
|   |-- adapters/     iptables, pfSense, FortiGate, Cisco ASA
|   |-- reports/      HTML & JSON report generators
|   |-- utils/        network math, logger, common helpers
|   |-- cli.py        Click-based CLI entry point
|   `-- api.py        Flask REST API
|-- tests/            pytest suite covering models, conflicts, adapters
|-- examples/         sample policies in YAML / JSON
`-- docs/             architecture & extension notes
```

---

## Roadmap

- Palo Alto PAN-OS adapter
- Native Terraform exporter
- Wireguard / nftables modernization helpers
- Graph-based policy visualization

---

## License

MIT - see [LICENSE](LICENSE).
