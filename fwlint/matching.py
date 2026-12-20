"""Address, port and rule space matching for fwlint."""

from __future__ import annotations

import ipaddress

from .models import AddressSet, FirewallRule, PortSet

_PRIVATE_V4 = tuple(
    ipaddress.ip_network(value)
    for value in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "127.0.0.0/8", "169.254.0.0/16")
)
_PRIVATE_V6 = tuple(
    ipaddress.ip_network(value) for value in ("fc00::/7", "fe80::/10", "::1/128")
)


def _networks_cover(cover_nets: tuple, target_net: ipaddress.IPv4Network | ipaddress.IPv6Network) -> bool:
    """True when the union of ``cover_nets`` contains every address in ``target_net``."""
    remaining = [target_net]
    for cover in cover_nets:
        next_remaining = []
        for rem in remaining:
            if cover.version != rem.version or not cover.overlaps(rem):
                next_remaining.append(rem)
            elif cover.supernet_of(rem) or cover == rem:
                continue  # fully covered
            else:
                next_remaining.extend(rem.address_exclude(cover))
        remaining = next_remaining
        if not remaining:
            return True
    return not remaining


def address_covers(cover: AddressSet, target: AddressSet) -> bool:
    """True when every address in ``target`` is inside ``cover``."""
    if cover.any:
        return True
    if target.any:
        return False
    return all(_networks_cover(cover.networks, net) for net in target.networks)


def address_overlaps(first: AddressSet, second: AddressSet) -> bool:
    """True when the two address sets share at least one address."""
    if first.any or second.any:
        return True
    for left in first.networks:
        for right in second.networks:
            if left.version == right.version and left.overlaps(right):
                return True
    return False


def _interval_covered(start: int, end: int, intervals: tuple[tuple[int, int], ...]) -> bool:
    cursor = start
    for low, high in intervals:
        if high < cursor:
            continue
        if low > cursor:
            return False
        if high >= end:
            return True
        cursor = high + 1
    return False


def port_covers(cover: PortSet, target: PortSet) -> bool:
    """True when every port in ``target`` is inside ``cover``."""
    if cover.any:
        return True
    if target.any:
        return False
    return all(_interval_covered(start, end, cover.intervals) for start, end in target.intervals)


def port_overlaps(first: PortSet, second: PortSet) -> bool:
    """True when the two port sets share at least one port."""
    if first.any or second.any:
        return True
    for low_a, high_a in first.intervals:
        for low_b, high_b in second.intervals:
            if low_a <= high_b and low_b <= high_a:
                return True
    return False


def port_contains(ports: PortSet, port: int) -> bool:
    """True when ``port`` is in the port set."""
    if ports.any:
        return True
    return any(low <= port <= high for low, high in ports.intervals)


def port_width(ports: PortSet) -> int:
    """Number of ports covered by a finite port set."""
    return sum(high - low + 1 for low, high in ports.intervals)


def protocols_cover(cover: frozenset[str], target: frozenset[str]) -> bool:
    return cover >= target


def protocols_overlap(first: frozenset[str], second: frozenset[str]) -> bool:
    return bool(first & second)


def rule_covers(cover: FirewallRule, target: FirewallRule) -> bool:
    """True when ``cover`` matches every packet that ``target`` can match."""
    return (
        protocols_cover(cover.protocols, target.protocols)
        and address_covers(cover.sources, target.sources)
        and address_covers(cover.destinations, target.destinations)
        and port_covers(cover.ports, target.ports)
    )


def rule_overlaps(first: FirewallRule, second: FirewallRule) -> bool:
    """True when the two rules can match at least one common packet."""
    return (
        protocols_overlap(first.protocols, second.protocols)
        and address_overlaps(first.sources, second.sources)
        and address_overlaps(first.destinations, second.destinations)
        and port_overlaps(first.ports, second.ports)
    )


def same_match(first: FirewallRule, second: FirewallRule) -> bool:
    """True when two rules have identical match criteria (action not compared)."""
    return (
        first.protocols == second.protocols
        and first.sources == second.sources
        and first.destinations == second.destinations
        and first.ports == second.ports
    )


def is_broad(addresses: AddressSet) -> bool:
    """True for ``any`` or a network /8 or wider (IPv4) or /16 or wider (IPv6)."""
    if addresses.any:
        return True
    for net in addresses.networks:
        limit = 8 if net.version == 4 else 16
        if net.prefixlen <= limit:
            return True
    return False


def _is_private_network(net: ipaddress.IPv4Network | ipaddress.IPv6Network) -> bool:
    ranges = _PRIVATE_V4 if net.version == 4 else _PRIVATE_V6
    return any(net.subnet_of(item) for item in ranges if item.version == net.version)


def is_public(addresses: AddressSet) -> bool:
    """True for ``any`` or when at least one network is not private, loopback or link-local."""
    if addresses.any:
        return True
    return any(not _is_private_network(net) for net in addresses.networks)
