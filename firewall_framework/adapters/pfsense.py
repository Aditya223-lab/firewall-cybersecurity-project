"""pfSense / OPNsense adapter.

Parses simplified pfSense XML <filter><rule>...</rule></filter> blocks and
generates equivalent XML. This implementation supports the subset of fields
that map cleanly onto the canonical model and is intended for policy import /
export, not full-fidelity backup restore.
"""
from __future__ import annotations

from typing import List, Optional
from xml.etree import ElementTree as ET

from firewall_framework.adapters.base import FirewallAdapter
from firewall_framework.core.models import (
    Action,
    Direction,
    PortRange,
    Protocol,
    Rule,
    RuleSet,
)


class PfSenseAdapter(FirewallAdapter):
    platform = "pfsense"

    # -------------------------------------------------------------- parse

    def parse(self, text: str) -> RuleSet:
        rs = self._new_ruleset("pfsense-import")
        root = ET.fromstring(text)
        filter_node = root.find(".//filter") if root.tag != "filter" else root
        if filter_node is None:
            return rs
        for rule_node in filter_node.findall("rule"):
            r = self._parse_rule(rule_node)
            if r is not None:
                rs.add(r)
        return rs

    def _parse_rule(self, node: ET.Element) -> Optional[Rule]:
        descr = (node.findtext("descr") or "").strip()
        action = Action.parse(node.findtext("type") or "pass")
        direction = Direction.parse(node.findtext("direction") or "in")
        protocol = Protocol.parse(node.findtext("protocol") or "any")

        iface = (node.findtext("interface") or "").strip() or None
        disabled = node.find("disabled") is not None
        log = node.find("log") is not None

        src_addr, src_ports = self._parse_endpoint(node.find("source"))
        dst_addr, dst_ports = self._parse_endpoint(node.find("destination"))

        return Rule(
            name=descr or "pfsense-rule",
            action=action,
            direction=direction,
            protocol=protocol,
            src=src_addr,
            dst=dst_addr,
            src_ports=src_ports,
            dst_ports=dst_ports,
            interface=iface,
            enabled=not disabled,
            logging=log,
            description=descr,
            platform=self.platform,
        )

    @staticmethod
    def _parse_endpoint(node: Optional[ET.Element]):
        if node is None:
            return ["any"], [PortRange.any()]
        if node.find("any") is not None:
            addr: List[str] = ["any"]
        else:
            addr = []
            for tag in ("address", "network"):
                v = node.findtext(tag)
                if v:
                    addr.append(v.strip())
            if not addr:
                addr = ["any"]
        port_txt = (node.findtext("port") or "").strip()
        ports = [PortRange.parse(port_txt)] if port_txt else [PortRange.any()]
        return addr, ports

    # ----------------------------------------------------------- generate

    def generate(self, ruleset: RuleSet) -> str:
        root = ET.Element("pfsense")
        filt = ET.SubElement(root, "filter")
        for rule in ruleset:
            filt.append(self._render(rule))
        return _pretty(root)

    def _render(self, rule: Rule) -> ET.Element:
        node = ET.Element("rule")
        ET.SubElement(node, "type").text = (
            "pass" if rule.action == Action.ALLOW
            else "reject" if rule.action == Action.REJECT
            else "block"
        )
        ET.SubElement(node, "descr").text = rule.description or rule.name
        ET.SubElement(node, "direction").text = (
            "in" if rule.direction == Direction.INBOUND else "out"
        )
        ET.SubElement(node, "protocol").text = rule.protocol.value
        if rule.interface:
            ET.SubElement(node, "interface").text = rule.interface
        if not rule.enabled:
            ET.SubElement(node, "disabled")
        if rule.logging:
            ET.SubElement(node, "log")
        self._render_endpoint(node, "source", rule.src, rule.src_ports[0])
        self._render_endpoint(node, "destination", rule.dst, rule.dst_ports[0])
        return node

    @staticmethod
    def _render_endpoint(
        parent: ET.Element,
        tag: str,
        addr: List[str],
        port: PortRange,
    ) -> None:
        ep = ET.SubElement(parent, tag)
        if not addr or addr == ["any"]:
            ET.SubElement(ep, "any")
        else:
            a = addr[0]
            child_tag = "network" if "/" in a else "address"
            ET.SubElement(ep, child_tag).text = a
        if not port.is_any:
            ET.SubElement(ep, "port").text = str(port)


def _pretty(node: ET.Element) -> str:
    from xml.dom import minidom
    return minidom.parseString(ET.tostring(node, "utf-8")).toprettyxml(indent="  ")
