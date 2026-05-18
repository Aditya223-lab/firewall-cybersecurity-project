"""Click-based command-line interface.

Subcommands:
    audit       Run a full audit and emit JSON / HTML reports.
    conflicts   Compare two rule sets (baseline vs candidate) for conflicts.
    convert     Translate a rule set between vendor formats.
    validate    Verify a YAML / JSON RuleSet round-trips and passes validation.
    serve       Launch the embedded Flask REST API.
"""
from __future__ import annotations

import json
import sys
from pathlib import Path

import click
from tabulate import tabulate

from firewall_framework import __version__
from firewall_framework.adapters import get_adapter, REGISTRY
from firewall_framework.core.audit import AuditEngine
from firewall_framework.core.conflict import ConflictEngine
from firewall_framework.core.parser import load_ruleset, save_ruleset
from firewall_framework.reports.html_report import write_html
from firewall_framework.reports.json_report import write_json
from firewall_framework.utils.logger import get_logger

log = get_logger("cli")


def _load_any(path: str, platform: str):
    """Load a rule set from either a vendor-native file or a canonical YAML/JSON."""
    p = Path(path)
    suffix = p.suffix.lower()
    if suffix in (".yaml", ".yml", ".json"):
        return load_ruleset(path)
    adapter = get_adapter(platform)
    return adapter.parse(p.read_text(encoding="utf-8"))


@click.group(help=f"Enterprise Firewall Management Framework (EFMF) v{__version__}")
@click.version_option(version=__version__, prog_name="efmf")
def cli() -> None:
    pass


# ----------------------------------------------------------------- audit
@cli.command(help="Run a full audit and emit reports.")
@click.option(
    "--platform",
    type=click.Choice(sorted(set(REGISTRY))),
    default="iptables",
    show_default=True,
)
@click.option("--input", "input_path", required=True, type=click.Path(exists=True))
@click.option("--report-json", "json_path", type=click.Path())
@click.option("--report-html", "html_path", type=click.Path())
@click.option("--fail-on", type=click.Choice(["low", "medium", "high", "critical"]),
              help="Exit non-zero if any finding exceeds this severity.")
def audit(platform, input_path, json_path, html_path, fail_on):
    rs = _load_any(input_path, platform)
    click.echo(f"Loaded {len(rs)} rules from {input_path}")
    engine = AuditEngine()
    report = engine.run(rs)
    click.echo(f"Overall score: {report.overall_score:.2f} ({report.overall_severity.value})")
    click.echo(f"Conflicts: {len(report.conflicts)}  Compliance issues: {len(report.compliance)}")

    if json_path:
        write_json(report, json_path)
        click.echo(f"  JSON report: {json_path}")
    if html_path:
        write_html(report, html_path)
        click.echo(f"  HTML report: {html_path}")

    if fail_on:
        thresholds = {"low": 2, "medium": 5, "high": 8, "critical": 10}
        if report.overall_score >= thresholds[fail_on]:
            click.echo(f"FAIL: score >= {fail_on}", err=True)
            sys.exit(2)


# ------------------------------------------------------------- conflicts
@cli.command(help="Detect conflicts between or within rule sets.")
@click.option("--baseline", "baseline_path", required=True, type=click.Path(exists=True))
@click.option("--candidate", "candidate_path", type=click.Path(exists=True),
              help="Optional second rule set; if omitted, --baseline is analyzed standalone.")
@click.option("--platform", default="iptables", type=click.Choice(sorted(set(REGISTRY))))
def conflicts(baseline_path, candidate_path, platform):
    rs = _load_any(baseline_path, platform)
    if candidate_path:
        rs2 = _load_any(candidate_path, platform)
        for r in rs2:
            rs.add(r)

    engine = ConflictEngine()
    findings = engine.analyze(rs)
    if not findings:
        click.echo("No conflicts detected.")
        return

    rows = [
        (
            c.severity.value.upper(),
            c.type.value,
            f"{c.rule_a_name or c.rule_a} <-> {c.rule_b_name or c.rule_b}",
            c.summary,
        )
        for c in findings
    ]
    click.echo(tabulate(rows, headers=["Severity", "Type", "Rules", "Summary"]))


# --------------------------------------------------------------- convert
@cli.command(help="Convert a rule set between vendor formats.")
@click.option("--from", "src_platform", required=True, type=click.Choice(sorted(set(REGISTRY))))
@click.option("--to", "dst_platform", required=True, type=click.Choice(sorted(set(REGISTRY))))
@click.option("--input", "input_path", required=True, type=click.Path(exists=True))
@click.option("--output", "output_path", required=True, type=click.Path())
def convert(src_platform, dst_platform, input_path, output_path):
    src = get_adapter(src_platform)
    dst = get_adapter(dst_platform)
    rs = src.parse(Path(input_path).read_text(encoding="utf-8"))
    Path(output_path).parent.mkdir(parents=True, exist_ok=True)
    Path(output_path).write_text(dst.generate(rs), encoding="utf-8")
    click.echo(f"Converted {len(rs)} rules: {src_platform} -> {dst_platform}")
    click.echo(f"Written: {output_path}")


# -------------------------------------------------------------- validate
@cli.command(help="Validate a canonical YAML / JSON rule set.")
@click.argument("path", type=click.Path(exists=True))
def validate(path):
    rs = load_ruleset(path)
    problems = rs.validate()
    if not problems:
        click.echo(f"OK - {len(rs)} rules valid")
        return
    for name, errs in problems:
        click.echo(f"X {name}: {', '.join(errs)}", err=True)
    sys.exit(1)


# ----------------------------------------------------------------- serve
@cli.command(help="Launch the embedded REST API.")
@click.option("--host", default="127.0.0.1", show_default=True)
@click.option("--port", default=8080, show_default=True, type=int)
@click.option("--debug/--no-debug", default=False)
def serve(host, port, debug):
    from firewall_framework.api import create_app
    app = create_app()
    app.run(host=host, port=port, debug=debug)


# ------------------------------------------------------------ summarize
@cli.command(help="Print a tabular summary of a rule set.")
@click.option("--platform", default="iptables", type=click.Choice(sorted(set(REGISTRY))))
@click.argument("path", type=click.Path(exists=True))
def summarize(platform, path):
    rs = _load_any(path, platform)
    rows = [
        (r.name, r.action.value, r.protocol.value,
         ",".join(r.src), ",".join(r.dst),
         ",".join(str(p) for p in r.dst_ports),
         "yes" if r.enabled else "no")
        for r in rs
    ]
    click.echo(tabulate(rows, headers=["Name", "Action", "Proto", "Src", "Dst", "Dport", "Enabled"]))


if __name__ == "__main__":
    cli()
