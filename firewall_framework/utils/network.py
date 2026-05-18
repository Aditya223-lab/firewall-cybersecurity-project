"""Network-math helpers used by the risk engine and reports."""
from __future__ import annotations

import ipaddress
from typing import Iterable, List

RFC1918 = [
    ipaddress.ip_network("10.0.0.0/8"),
    ipaddress.ip_network("172.16.0.0/12"),
    ipaddress.ip_network("192.168.0.0/16"),
]

RFC4193 = [ipaddress.ip_network("fc00::/7")]


def is_rfc1918(network: str) -> bool:
    try:
        net = ipaddress.ip_network(network, strict=False)
    except ValueError:
        return False
    if net.version == 4:
        return any(net.subnet_of(r) for r in RFC1918)
    return any(net.subnet_of(r) for r in RFC4193)


def is_internet_facing(network: str) -> bool:
    """A pragmatic check: is the network global / routable?"""
    try:
        net = ipaddress.ip_network(network, strict=False)
    except ValueError:
        return False
    if net.is_loopback or net.is_link_local or net.is_multicast or net.is_reserved:
        return False
    if net.version == 4:
        if any(net.subnet_of(r) for r in RFC1918):
            return False
    else:
        if any(net.subnet_of(r) for r in RFC4193):
            return False
    return True


def expand_cidr(network: str, max_hosts: int = 256) -> List[str]:
    """Expand a CIDR into individual host addresses, with an upper bound."""
    net = ipaddress.ip_network(network, strict=False)
    out: List[str] = []
    for ip in net.hosts():
        out.append(str(ip))
        if len(out) >= max_hosts:
            break
    return out


def summarize_networks(networks: Iterable[str]) -> List[str]:
    """Coalesce overlapping / adjacent networks into the minimum supernet set."""
    parsed = []
    for n in networks:
        try:
            parsed.append(ipaddress.ip_network(n, strict=False))
        except ValueError:
            continue
    v4 = [n for n in parsed if n.version == 4]
    v6 = [n for n in parsed if n.version == 6]
    out: List[str] = []
    out.extend(str(n) for n in ipaddress.collapse_addresses(v4))
    out.extend(str(n) for n in ipaddress.collapse_addresses(v6))
    return out
