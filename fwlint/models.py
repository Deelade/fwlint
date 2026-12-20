"""Data models shared by the fwlint modules."""

from __future__ import annotations

import ipaddress
from dataclasses import dataclass, field
from typing import Any

SEVERITIES = ("critical", "high", "medium", "low")
SEVERITY_RANK = {"critical": 4, "high": 3, "medium": 2, "low": 1}
ALL_PROTOCOLS = frozenset({"tcp", "udp"})

Network = ipaddress.IPv4Network | ipaddress.IPv6Network


class FirewallError(Exception):
    """Raised when a ruleset file cannot be read, parsed or understood."""


@dataclass(frozen=True)
class Rule:
    """Metadata for one detection rule."""

    id: str
    title: str
    severity: str
    description: str
    remediation: str
    security_severity: str
    tags: tuple[str, ...]


@dataclass(frozen=True)
class AddressSet:
    """Normalized source or destination addresses: ``any`` or a list of networks."""

    any: bool
    networks: tuple[Network, ...] = ()


@dataclass(frozen=True)
class PortSet:
    """Normalized ports: ``any`` or sorted, merged inclusive intervals."""

    any: bool
    intervals: tuple[tuple[int, int], ...] = ()


@dataclass(frozen=True)
class FirewallRule:
    """One normalized firewall rule of a ruleset."""

    index: int
    name: str
    has_name: bool
    action: str
    sources: AddressSet
    destinations: AddressSet
    ports: PortSet
    protocols: frozenset[str]
    log: bool


@dataclass(frozen=True)
class Ruleset:
    """One parsed firewall ruleset document."""

    name: str
    default_policy: str
    rules: tuple[FirewallRule, ...]


@dataclass(frozen=True)
class Finding:
    """One rule hit on one firewall rule or on the ruleset itself."""

    rule_id: str
    severity: str
    file: str
    rule_index: int
    rule_name: str
    title: str
    detail: str
    remediation: str
    evidence: dict[str, Any]

    def to_dict(self) -> dict[str, Any]:
        return {
            "rule_id": self.rule_id,
            "severity": self.severity,
            "file": self.file,
            "rule_index": self.rule_index,
            "rule_name": self.rule_name,
            "title": self.title,
            "detail": self.detail,
            "remediation": self.remediation,
            "evidence": self.evidence,
        }


@dataclass(frozen=True)
class ScanResult:
    """Result of scanning one ruleset file or a directory of rulesets."""

    files_scanned: int
    findings: tuple[Finding, ...] = field(default_factory=tuple)

    def summary(self) -> dict[str, int]:
        counts: dict[str, int] = {"total": len(self.findings)}
        for severity in SEVERITIES:
            counts[severity] = sum(1 for f in self.findings if f.severity == severity)
        return counts
