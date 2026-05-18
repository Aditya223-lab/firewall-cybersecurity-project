"""Flask REST API exposing the framework's capabilities.

Endpoints (versioned under /api/v1):

    GET  /healthz                       - liveness probe
    GET  /api/v1/platforms              - list supported adapters
    POST /api/v1/parse                  - vendor text -> canonical JSON RuleSet
    POST /api/v1/generate               - canonical RuleSet -> vendor text
    POST /api/v1/audit                  - run full audit, return JSON report
    POST /api/v1/audit/html             - run full audit, return HTML report
    POST /api/v1/conflicts              - return conflict findings only
    POST /api/v1/risk                   - return per-rule risk findings only
"""
from __future__ import annotations

from flask import Flask, Response, jsonify, request

from firewall_framework import __version__
from firewall_framework.adapters import REGISTRY, get_adapter
from firewall_framework.core.audit import AuditEngine
from firewall_framework.core.conflict import ConflictEngine
from firewall_framework.core.models import RuleSet
from firewall_framework.core.risk import RiskEngine
from firewall_framework.reports.html_report import render_html
from firewall_framework.utils.logger import get_logger

log = get_logger("api")


def create_app() -> Flask:
    app = Flask(__name__)

    # -------------------------------------------------------------- meta

    @app.get("/healthz")
    def healthz():
        return jsonify({"status": "ok", "version": __version__})

    @app.get("/api/v1/platforms")
    def platforms():
        return jsonify({"platforms": sorted(set(REGISTRY))})

    # ------------------------------------------------------------ parse

    @app.post("/api/v1/parse")
    def parse():
        payload = request.get_json(force=True, silent=True) or {}
        platform = payload.get("platform", "iptables")
        text = payload.get("text", "")
        try:
            adapter = get_adapter(platform)
            rs = adapter.parse(text)
        except Exception as exc:    # surface errors as 400
            return jsonify({"error": str(exc)}), 400
        return jsonify(rs.to_dict())

    # --------------------------------------------------------- generate

    @app.post("/api/v1/generate")
    def generate():
        payload = request.get_json(force=True, silent=True) or {}
        platform = payload.get("platform", "iptables")
        ruleset = payload.get("ruleset", {})
        try:
            adapter = get_adapter(platform)
            rs = RuleSet.from_dict(ruleset)
            output = adapter.generate(rs)
        except Exception as exc:
            return jsonify({"error": str(exc)}), 400
        return Response(output, mimetype="text/plain")

    # ------------------------------------------------------------ audit

    @app.post("/api/v1/audit")
    def audit():
        rs = _load_ruleset_from_request()
        if isinstance(rs, tuple):
            return rs
        report = AuditEngine().run(rs)
        return jsonify(report.to_dict())

    @app.post("/api/v1/audit/html")
    def audit_html():
        rs = _load_ruleset_from_request()
        if isinstance(rs, tuple):
            return rs
        report = AuditEngine().run(rs)
        return Response(render_html(report), mimetype="text/html")

    # -------------------------------------------------------- conflicts

    @app.post("/api/v1/conflicts")
    def conflicts():
        rs = _load_ruleset_from_request()
        if isinstance(rs, tuple):
            return rs
        findings = ConflictEngine().analyze(rs)
        return jsonify({
            "count": len(findings),
            "conflicts": [c.to_dict() for c in findings],
            "summary": ConflictEngine.summarize(findings),
        })

    # ------------------------------------------------------------- risk

    @app.post("/api/v1/risk")
    def risk():
        rs = _load_ruleset_from_request()
        if isinstance(rs, tuple):
            return rs
        risk_engine = RiskEngine()
        out = {}
        for rule in rs:
            findings = risk_engine.analyze_rule(rule)
            out[rule.rule_id] = {
                "rule_name": rule.name,
                "score": RiskEngine.aggregate_score(findings),
                "severity": RiskEngine.overall_severity(
                    RiskEngine.aggregate_score(findings)).value,
                "findings": [f.to_dict() for f in findings],
            }
        return jsonify(out)

    return app


def _load_ruleset_from_request():
    """Build a RuleSet from a request that may carry either a canonical
    `ruleset` JSON body, or `platform` + `text` for vendor parsing."""
    payload = request.get_json(force=True, silent=True) or {}
    if "ruleset" in payload:
        try:
            return RuleSet.from_dict(payload["ruleset"])
        except Exception as exc:
            return jsonify({"error": str(exc)}), 400
    if "text" in payload and "platform" in payload:
        try:
            return get_adapter(payload["platform"]).parse(payload["text"])
        except Exception as exc:
            return jsonify({"error": str(exc)}), 400
    return jsonify({"error": "request must include 'ruleset' or 'platform'+'text'"}), 400


# Allow `python -m firewall_framework.api` for quick local testing
if __name__ == "__main__":
    create_app().run(host="127.0.0.1", port=8080, debug=True)
