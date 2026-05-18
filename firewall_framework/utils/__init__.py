"""Shared utility helpers used across the framework."""

from firewall_framework.utils.logger import get_logger
from firewall_framework.utils.network import (
    expand_cidr,
    is_internet_facing,
    is_rfc1918,
    summarize_networks,
)

__all__ = [
    "get_logger",
    "expand_cidr",
    "is_internet_facing",
    "is_rfc1918",
    "summarize_networks",
]
