"""IPv4/IPv6 CIDR allowlist and network-scope classifier."""
from __future__ import annotations

import ipaddress


def classify_ip_scope(ip_str: str) -> str:
    """Classifies an IP string as LOOPBACK, PRIVATE, DOCUMENTATION, RESERVED, PUBLIC, or INVALID."""
    try:
        addr = ipaddress.ip_address(ip_str.strip())
    except ValueError:
        return "INVALID"
    if addr.is_loopback:
        return "LOOPBACK"
    if isinstance(addr, ipaddress.IPv4Address):
        doc_nets = (
            ipaddress.IPv4Network("192.0.2.0/24"),
            ipaddress.IPv4Network("198.51.100.0/24"),
            ipaddress.IPv4Network("203.0.113.0/24"),
        )
        if any(addr in net for net in doc_nets):
            return "DOCUMENTATION"
    if addr.is_private:
        return "PRIVATE"
    if addr.is_reserved or addr.is_multicast or addr.is_link_local:
        return "RESERVED"
    return "PUBLIC"


class CidrAllowlist:
    """Matches IPv4/IPv6 addresses against authorized CIDR ranges."""

    def __init__(self, cidrs: list[str]) -> None:
        self.networks = [ipaddress.ip_network(c.strip(), strict=False) for c in cidrs if c.strip()]

    def is_allowed(self, ip_str: str) -> bool:
        try:
            addr = ipaddress.ip_address(ip_str.strip())
        except ValueError:
            return False
        return any(addr in net for net in self.networks)
