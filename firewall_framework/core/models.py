"""Canonical, vendor-neutral firewall rule model.

Every adapter normalizes its native syntax into the structures defined in this
module. Downstream engines (conflict, risk, audit) operate exclusively on
this representation, so they remain decoupled from any specific vendor.
"""
from __future__ import annotations

import ipaddress
import json
import uuid
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from enum import Enum
from typing import Iterable, Iterator, List, Optional, Sequence, Set, Tuple, Union

IPNetwork = Union[ipaddress.IPv4Network, ipaddress.IPv6Network]
ANY_IPV4 = ipaddress.ip_network("0.0.0.0/0")
ANY_IPV6 = ipaddress.ip_network("::/0")


class Action(str, Enum):
    """What the firewall should do when a packet matches a rule."""

    ALLOW = "allow"
    DENY = "deny"
    REJECT = "reject"
    LOG = "log"
    NAT = "nat"

    @classmethod
    def parse(cls, value: str) -> "Action":
        value = (value or "").strip().lower()
        mapping = {
            "accept": cls.ALLOW,
            "permit": cls.ALLOW,
            "allow": cls.ALLOW,
            "pass": cls.ALLOW,
            "drop": cls.DENY,
            "deny": cls.DENY,
            "block": cls.DENY,
            "reject": cls.REJECT,
            "log": cls.LOG,
            "nat": cls.NAT,
            "snat": cls.NAT,
            "dnat": cls.NAT,
        }
        if value not in mapping:
            raise ValueError(f"unknown action: {value!r}")
        return mapping[value]


class Direction(str, Enum):
    """Direction of traffic relative to the protected boundary."""

    INBOUND = "inbound"
    OUTBOUND = "outbound"
    BIDIRECTIONAL = "bidirectional"

    @classmethod
    def parse(cls, value: str) -> "Direction":
        value = (value or "").strip().lower()
        if value in {"in", "input", "inbound", "ingress"}:
            return cls.INBOUND
        if value in {"out", "output", "outbound", "egress"}:
            return cls.OUTBOUND
        return cls.BIDIRECTIONAL


class Protocol(str, Enum):
    """L4 protocol selectors supported by the framework."""

    ANY = "any"
    TCP = "tcp"
    UDP = "udp"
    ICMP = "icmp"
    ICMPV6 = "icmpv6"
    ESP = "esp"
    AH = "ah"
    GRE = "gre"

    @classmethod
    def parse(cls, value: Optional[str]) -> "Protocol":
        if value is None or str(value).strip() == "":
            return cls.ANY
        v = str(value).strip().lower()
        for p in cls:
            if p.value == v:
                return p
        if v in {"ip", "all", "*"}:
            return cls.ANY
        raise ValueError(f"unknown protocol: {value!r}")


class Severity(str, Enum):
    """Severity buckets reused by both conflict and risk engines."""

    INFO = "info"
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"

    @property
    def score(self) -> int:
        return {"info": 0, "low": 2, "medium": 5, "high": 8, "critical": 10}[self.value]


@dataclass(frozen=True)
class PortRange:
    """Inclusive L4 port range. `start=0, end=65535` represents 'any'."""

    start: int = 0
    end: int = 65535

    def __post_init__(self) -> None:
        if not (0 <= self.start <= 65535 and 0 <= self.end <= 65535):
            raise ValueError(f"port out of range: {self.start}-{self.end}")
        if self.start > self.end:
            raise ValueError(f"start {self.start} > end {self.end}")

    @classmethod
    def any(cls) -> "PortRange":
        return cls(0, 65535)

    @classmethod
    def parse(cls, value: Union[str, int, None]) -> "PortRange":
        if value is None or value == "" or value == "any" or value == "*":
            return cls.any()
        if isinstance(value, int):
            return cls(value, value)
        s = str(value).strip()
        if "-" in s:
            lo, hi = s.split("-", 1)
            return cls(int(lo), int(hi))
        if ":" in s:
            lo, hi = s.split(":", 1)
            return cls(int(lo), int(hi))
        p = int(s)
        return cls(p, p)

    @property
    def is_any(self) -> bool:
        return self.start == 0 and self.end == 65535

    @property
    def width(self) -> int:
        return self.end - self.start + 1

    def overlaps(self, other: "PortRange") -> bool:
        return not (self.end < other.start or other.end < self.start)

    def contains(self, other: "PortRange") -> bool:
        return self.start <= other.start and self.end >= other.end

    def __str__(self) -> str:
        if self.is_any:
            return "any"
        if self.start == self.end:
            return str(self.start)
        return f"{self.start}-{self.end}"


def parse_network(value: Union[str, IPNetwork, None]) -> IPNetwork:
    """Normalize a string / object into an `ipaddress` network."""
    if value is None or value == "" or value in {"any", "*", "0.0.0.0/0"}:
        return ANY_IPV4
    if isinstance(value, (ipaddress.IPv4Network, ipaddress.IPv6Network)):
        return value
    s = str(value).strip()
    if "/" not in s and ":" not in s and "." in s:
        s = f"{s}/32"
    return ipaddress.ip_network(s, strict=False)


def network_is_any(net: IPNetwork) -> bool:
    return net in (ANY_IPV4, ANY_IPV6)


def networks_overlap(a: IPNetwork, b: IPNetwork) -> bool:
    if a.version != b.version:
        return False
    return a.overlaps(b)


def network_contains(parent: IPNetwork, child: IPNetwork) -> bool:
    if parent.version != child.version:
        return False
    return parent.supernet_of(child)


@dataclass
class Rule:
    """The canonical normalized firewall rule.

    All fields are deliberately optional and default to "any" so that adapters
    can construct partial rules from sparse vendor configurations without
    raising. Validation lives in `validate()`, which is invoked by the audit
    pipeline before any analysis runs.
    """

    name: str = ""
    rule_id: str = field(default_factory=lambda: uuid.uuid4().hex[:12])
    action: Action = Action.DENY
    direction: Direction = Direction.INBOUND
    protocol: Protocol = Protocol.ANY
    src: List[str] = field(default_factory=lambda: ["any"])
    dst: List[str] = field(default_factory=lambda: ["any"])
    src_ports: List[PortRange] = field(default_factory=lambda: [PortRange.any()])
    dst_ports: List[PortRange] = field(default_factory=lambda: [PortRange.any()])
    src_zone: Optional[str] = None
    dst_zone: Optional[str] = None
    interface: Optional[str] = None
    enabled: bool = True
    logging: bool = False
    stateful: bool = True
    description: str = ""
    tags: List[str] = field(default_factory=list)
    platform: str = "generic"
    priority: int = 1000
    created_at: str = field(
        default_factory=lambda: datetime.now(timezone.utc).isoformat()
    )

    # ----------------------------------------------------------------- helpers

    def src_networks(self) -> List[IPNetwork]:
        return [parse_network(v) for v in self.src]

    def dst_networks(self) -> List[IPNetwork]:
        return [parse_network(v) for v in self.dst]

    @property
    def is_any_source(self) -> bool:
        return any(network_is_any(n) for n in self.src_networks())

    @property
    def is_any_destination(self) -> bool:
        return any(network_is_any(n) for n in self.dst_networks())

    @property
    def is_any_port(self) -> bool:
        return all(p.is_any for p in self.dst_ports)

    @property
    def is_any_protocol(self) -> bool:
        return self.protocol == Protocol.ANY

    @property
    def is_any_any(self) -> bool:
        return (
            self.is_any_source
            and self.is_any_destination
            and self.is_any_port
            and self.is_any_protocol
        )

    # --------------------------------------------------------------- semantics

    def matches_packet(
        self,
        protocol: Protocol,
        src_ip: str,
        dst_ip: str,
        dst_port: int,
    ) -> bool:
        """Lightweight policy simulation - useful for tests / what-if queries."""
        if self.protocol != Protocol.ANY and self.protocol != protocol:
            return False
        sip = ipaddress.ip_address(src_ip)
        dip = ipaddress.ip_address(dst_ip)
        if not any(sip in n for n in self.src_networks()):
            return False
        if not any(dip in n for n in self.dst_networks()):
            return False
        if not any(p.start <= dst_port <= p.end for p in self.dst_ports):
            return False
        return True

    def overlaps(self, other: "Rule") -> bool:
        """Does this rule's match space intersect with `other`'s?"""
        if self.protocol != Protocol.ANY and other.protocol != Protocol.ANY:
            if self.protocol != other.protocol:
                return False
        if not _any_pair_overlaps(self.src_networks(), other.src_networks()):
            return False
        if not _any_pair_overlaps(self.dst_networks(), other.dst_networks()):
            return False
        if not _any_port_overlap(self.dst_ports, other.dst_ports):
            return False
        return True

    def is_subset_of(self, other: "Rule") -> bool:
        """True if every packet this rule matches is also matched by `other`."""
        if other.protocol != Protocol.ANY and self.protocol != other.protocol:
            return False
        if not _all_contained(self.src_networks(), other.src_networks()):
            return False
        if not _all_contained(self.dst_networks(), other.dst_networks()):
            return False
        if not _all_ports_contained(self.dst_ports, other.dst_ports):
            return False
        return True

    # ----------------------------------------------------------------- export

    def to_dict(self) -> dict:
        d = asdict(self)
        d["action"] = self.action.value
        d["direction"] = self.direction.value
        d["protocol"] = self.protocol.value
        d["src_ports"] = [str(p) for p in self.src_ports]
        d["dst_ports"] = [str(p) for p in self.dst_ports]
        return d

    def to_json(self) -> str:
        return json.dumps(self.to_dict(), indent=2, sort_keys=True)

    @classmethod
    def from_dict(cls, data: dict) -> "Rule":
        return cls(
            name=data.get("name", ""),
            rule_id=data.get("rule_id", uuid.uuid4().hex[:12]),
            action=Action.parse(data.get("action", "deny")),
            direction=Direction.parse(data.get("direction", "inbound")),
            protocol=Protocol.parse(data.get("protocol", "any")),
            src=list(data.get("src", ["any"])),
            dst=list(data.get("dst", ["any"])),
            src_ports=[PortRange.parse(p) for p in data.get("src_ports", ["any"])],
            dst_ports=[PortRange.parse(p) for p in data.get("dst_ports", ["any"])],
            src_zone=data.get("src_zone"),
            dst_zone=data.get("dst_zone"),
            interface=data.get("interface"),
            enabled=bool(data.get("enabled", True)),
            logging=bool(data.get("logging", False)),
            stateful=bool(data.get("stateful", True)),
            description=data.get("description", ""),
            tags=list(data.get("tags", [])),
            platform=data.get("platform", "generic"),
            priority=int(data.get("priority", 1000)),
        )

    # ----------------------------------------------------------------- checks

    def validate(self) -> List[str]:
        """Return a list of validation error strings (empty == valid)."""
        errors: List[str] = []
        if not self.name:
            errors.append("rule name is required")
        try:
            self.src_networks()
        except ValueError as exc:
            errors.append(f"invalid src network: {exc}")
        try:
            self.dst_networks()
        except ValueError as exc:
            errors.append(f"invalid dst network: {exc}")
        if not self.src_ports:
            errors.append("src_ports may not be empty")
        if not self.dst_ports:
            errors.append("dst_ports may not be empty")
        return errors


def _any_pair_overlaps(a: Sequence[IPNetwork], b: Sequence[IPNetwork]) -> bool:
    for x in a:
        for y in b:
            if networks_overlap(x, y):
                return True
    return False


def _any_port_overlap(a: Sequence[PortRange], b: Sequence[PortRange]) -> bool:
    for x in a:
        for y in b:
            if x.overlaps(y):
                return True
    return False


def _all_contained(child: Sequence[IPNetwork], parent: Sequence[IPNetwork]) -> bool:
    for c in child:
        if not any(network_contains(p, c) for p in parent):
            return False
    return True


def _all_ports_contained(child: Sequence[PortRange], parent: Sequence[PortRange]) -> bool:
    for c in child:
        if not any(p.contains(c) for p in parent):
            return False
    return True


@dataclass
class RuleSet:
    """An ordered collection of rules belonging to a single policy."""

    name: str = "default"
    platform: str = "generic"
    rules: List[Rule] = field(default_factory=list)
    description: str = ""
    version: str = "1.0.0"
    metadata: dict = field(default_factory=dict)

    # iteration / container protocol
    def __iter__(self) -> Iterator[Rule]:
        return iter(self.rules)

    def __len__(self) -> int:
        return len(self.rules)

    def __getitem__(self, idx: int) -> Rule:
        return self.rules[idx]

    # mutation
    def add(self, rule: Rule) -> None:
        self.rules.append(rule)

    def extend(self, rules: Iterable[Rule]) -> None:
        for r in rules:
            self.add(r)

    def remove(self, rule_id: str) -> bool:
        before = len(self.rules)
        self.rules = [r for r in self.rules if r.rule_id != rule_id]
        return len(self.rules) != before

    def get(self, rule_id: str) -> Optional[Rule]:
        for r in self.rules:
            if r.rule_id == rule_id:
                return r
        return None

    # bulk operations
    def by_action(self, action: Action) -> List[Rule]:
        return [r for r in self.rules if r.action == action]

    def enabled_rules(self) -> List[Rule]:
        return [r for r in self.rules if r.enabled]

    def disabled_rules(self) -> List[Rule]:
        return [r for r in self.rules if not r.enabled]

    def unique_tags(self) -> Set[str]:
        return {t for r in self.rules for t in r.tags}

    def validate(self) -> List[Tuple[str, List[str]]]:
        return [
            (r.name or r.rule_id, errs)
            for r in self.rules
            if (errs := r.validate())
        ]

    # serialization
    def to_dict(self) -> dict:
        return {
            "name": self.name,
            "platform": self.platform,
            "description": self.description,
            "version": self.version,
            "metadata": self.metadata,
            "rules": [r.to_dict() for r in self.rules],
        }

    def to_json(self) -> str:
        return json.dumps(self.to_dict(), indent=2, sort_keys=True)

    @classmethod
    def from_dict(cls, data: dict) -> "RuleSet":
        rs = cls(
            name=data.get("name", "default"),
            platform=data.get("platform", "generic"),
            description=data.get("description", ""),
            version=data.get("version", "1.0.0"),
            metadata=dict(data.get("metadata", {})),
        )
        rs.rules = [Rule.from_dict(r) for r in data.get("rules", [])]
        return rs
