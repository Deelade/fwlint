"""Ruleset loading, parsing and scanning."""

from __future__ import annotations

import ipaddress
import json
from pathlib import Path
from typing import Any

from .models import (
    ALL_PROTOCOLS,
    AddressSet,
    FirewallError,
    FirewallRule,
    PortSet,
    Ruleset,
    SEVERITY_RANK,
    ScanResult,
)
from .rules import evaluate_ruleset


def format_address_set(addresses: AddressSet) -> str:
    """Canonical text for an address set."""
    if addresses.any:
        return "any"
    return ",".join(str(net) for net in addresses.networks)


def format_ports(ports: PortSet) -> str:
    """Canonical text for a port set."""
    if ports.any:
        return "any"
    parts: list[str] = []
    for low, high in ports.intervals:
        parts.append(str(low) if low == high else f"{low}-{high}")
    return ",".join(parts)


def format_protocols(protocols: frozenset[str]) -> str:
    """Canonical text for a protocol set."""
    if protocols == ALL_PROTOCOLS:
        return "any"
    return ",".join(sorted(protocols))


def parse_address_set(value: Any, field: str, label: str) -> AddressSet:
    """Parse ``any``, one CIDR, a comma list or a JSON list of addresses."""
    if isinstance(value, str):
        items: list[Any] = [item.strip() for item in value.split(",")]
    elif isinstance(value, list):
        items = value
    else:
        raise FirewallError(
            f"{label}: {field} must be 'any', a CIDR string or a comma-separated list"
        )
    cleaned: list[str] = []
    for item in items:
        if not isinstance(item, str):
            raise FirewallError(f"{label}: {field} must contain only strings")
        stripped = item.strip()
        if not stripped:
            raise FirewallError(f"{label}: {field} contains an empty entry")
        cleaned.append(stripped)
    if not cleaned:
        raise FirewallError(f"{label}: {field} must not be empty")
    if any(item.lower() == "any" for item in cleaned):
        if len(cleaned) != 1:
            raise FirewallError(
                f"{label}: {field} cannot combine 'any' with other addresses"
            )
        return AddressSet(any=True, networks=())
    networks = set()
    for item in cleaned:
        try:
            networks.add(ipaddress.ip_network(item, strict=False))
        except ValueError as exc:
            raise FirewallError(
                f"{label}: invalid {field} address or CIDR: {item!r}"
            ) from exc
    ordered = tuple(
        sorted(networks, key=lambda net: (net.version, int(net.network_address), net.prefixlen))
    )
    return AddressSet(any=False, networks=ordered)


def parse_port_set(value: Any, field: str, label: str) -> PortSet:
    """Parse ``any``, a port, a range, a comma list or a JSON list of ports."""
    if isinstance(value, bool):
        raise FirewallError(f"{label}: {field} must not be a boolean")
    if isinstance(value, int):
        items: list[Any] = [value]
    elif isinstance(value, str):
        items = [item.strip() for item in value.split(",")]
    elif isinstance(value, list):
        items = value
    else:
        raise FirewallError(
            f"{label}: {field} must be 'any', a port, a range or a comma-separated list"
        )
    cleaned: list[str] = []
    for item in items:
        if isinstance(item, bool) or not isinstance(item, (str, int)):
            raise FirewallError(f"{label}: {field} must contain only port numbers or ranges")
        text = str(item).strip()
        if not text:
            raise FirewallError(f"{label}: {field} contains an empty entry")
        cleaned.append(text)
    if not cleaned:
        raise FirewallError(f"{label}: {field} must not be empty")
    if any(item.lower() == "any" for item in cleaned):
        if len(cleaned) != 1:
            raise FirewallError(f"{label}: {field} cannot combine 'any' with other ports")
        return PortSet(any=True, intervals=())
    raw: list[tuple[int, int]] = []
    for item in cleaned:
        if "-" in item:
            pieces = item.split("-")
            if len(pieces) != 2:
                raise FirewallError(f"{label}: invalid {field} port range: {item!r}")
            left, right = pieces[0].strip(), pieces[1].strip()
        else:
            left = right = item
        if not left.isdigit() or not right.isdigit():
            raise FirewallError(f"{label}: invalid {field} port: {item!r}")
        low, high = int(left), int(right)
        if low > high:
            raise FirewallError(f"{label}: {field} range starts above its end: {item!r}")
        if low < 0 or high > 65535:
            raise FirewallError(f"{label}: {field} port is outside 0-65535: {item!r}")
        raw.append((low, high))
    raw.sort()
    merged: list[tuple[int, int]] = []
    for low, high in raw:
        if merged and low <= merged[-1][1] + 1:
            merged[-1] = (merged[-1][0], max(merged[-1][1], high))
        else:
            merged.append((low, high))
    return PortSet(any=False, intervals=tuple(merged))


def parse_protocols(value: Any, label: str) -> frozenset[str]:
    """Parse ``tcp``, ``udp`` or ``any`` into a protocol set."""
    if not isinstance(value, str):
        raise FirewallError(f"{label}: protocol must be 'tcp', 'udp' or 'any'")
    cleaned = value.strip().lower()
    if cleaned == "any":
        return ALL_PROTOCOLS
    if cleaned in ("tcp", "udp"):
        return frozenset({cleaned})
    raise FirewallError(
        f"{label}: protocol must be 'tcp', 'udp' or 'any', got {value!r}"
    )


def parse_rule(raw: Any, index: int, label: str) -> FirewallRule:
    """Validate and normalize one rule object."""
    rule_label = f"{label}: rule {index}"
    if not isinstance(raw, dict):
        raise FirewallError(f"{rule_label}: must be a JSON object")
    action_raw = raw.get("action")
    if not isinstance(action_raw, str) or action_raw.strip().lower() not in (
        "allow",
        "deny",
    ):
        raise FirewallError(f"{rule_label}: action must be 'allow' or 'deny'")
    action = action_raw.strip().lower()
    for field in ("source", "destination", "port", "protocol"):
        if field not in raw:
            raise FirewallError(f"{rule_label}: missing required field '{field}'")
    name_raw = raw.get("name")
    if name_raw is not None and not isinstance(name_raw, str):
        raise FirewallError(f"{rule_label}: name must be a string")
    has_name = isinstance(name_raw, str) and bool(name_raw.strip())
    name = name_raw.strip() if has_name else f"rule-{index}"
    log_raw = raw.get("log", False)
    if not isinstance(log_raw, bool):
        raise FirewallError(f"{rule_label}: log must be true or false")
    return FirewallRule(
        index=index,
        name=name,
        has_name=has_name,
        action=action,
        sources=parse_address_set(raw["source"], "source", rule_label),
        destinations=parse_address_set(raw["destination"], "destination", rule_label),
        ports=parse_port_set(raw["port"], "port", rule_label),
        protocols=parse_protocols(raw["protocol"], rule_label),
        log=log_raw,
    )


def parse_ruleset(data: Any, label: str = "ruleset") -> Ruleset:
    """Validate and normalize a decoded ruleset document."""
    if not isinstance(data, dict):
        raise FirewallError(f"{label}: ruleset document must be a JSON object")
    name_raw = data.get("name")
    if name_raw is None:
        name = "unnamed"
    elif not isinstance(name_raw, str):
        raise FirewallError(f"{label}: 'name' must be a string")
    else:
        name = name_raw.strip() or "unnamed"
    policy_raw = data.get("default_policy")
    if not isinstance(policy_raw, str) or policy_raw.strip().lower() not in (
        "allow",
        "deny",
    ):
        raise FirewallError(f"{label}: default_policy must be 'allow' or 'deny'")
    default_policy = policy_raw.strip().lower()
    raw_rules = data.get("rules")
    if not isinstance(raw_rules, list):
        raise FirewallError(f"{label}: 'rules' must be a list of rule objects")
    rules = tuple(parse_rule(raw, index, label) for index, raw in enumerate(raw_rules))
    return Ruleset(name=name, default_policy=default_policy, rules=rules)


def load_ruleset_file(path: Path, label: str | None = None) -> Ruleset:
    """Read, decode and parse one ruleset JSON file."""
    label = label or path.as_posix()
    try:
        text = path.read_text(encoding="utf-8")
    except UnicodeDecodeError as exc:
        raise FirewallError(f"{label}: file is not valid UTF-8 text") from exc
    except OSError as exc:
        raise FirewallError(
            f"{label}: cannot read file: {exc.strerror or exc}"
        ) from exc
    try:
        data = json.loads(text)
    except json.JSONDecodeError as exc:
        raise FirewallError(
            f"{label}: invalid JSON: {exc.msg} "
            f"(line {exc.lineno}, column {exc.colno})"
        ) from exc
    return parse_ruleset(data, label)


def scan_path(path: str | Path) -> ScanResult:
    """Scan one ruleset file or every ``*.json`` file under a directory."""
    root = Path(path)
    if not root.exists():
        raise FirewallError(f"{root}: no such file or directory")

    if root.is_dir():
        files = sorted(
            (candidate for candidate in root.rglob("*.json") if candidate.is_file()),
            key=lambda candidate: candidate.as_posix(),
        )
        if not files:
            raise FirewallError(f"{root}: no .json ruleset files found")
    else:
        files = [root]

    findings = []
    for file_path in files:
        label = file_path.as_posix()
        ruleset = load_ruleset_file(file_path, label)
        findings.extend(evaluate_ruleset(ruleset, label))

    findings.sort(
        key=lambda f: (-SEVERITY_RANK[f.severity], f.file, f.rule_index, f.rule_id)
    )
    return ScanResult(files_scanned=len(files), findings=tuple(findings))
