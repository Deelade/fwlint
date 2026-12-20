"""Detection rules and ruleset evaluation for fwlint."""

from __future__ import annotations

from .models import ALL_PROTOCOLS, Finding, Rule, Ruleset

SENSITIVE_PORTS: tuple[int, ...] = (22, 23, 1433, 3306, 3389, 5432, 6379, 27017)

RULES: tuple[Rule, ...] = (
    Rule(
        id="FW-001",
        title="Allow any to any on all ports",
        severity="critical",
        description=(
            "An allow rule matches any source, any destination, every port and every "
            "protocol, so the firewall permits all traffic."
        ),
        remediation=(
            "Delete the rule or scope source, destination, port and protocol to the "
            "traffic the service actually needs."
        ),
        security_severity="9.0",
        tags=("security", "firewall", "network", "any-any"),
    ),
    Rule(
        id="FW-002",
        title="Default policy is allow",
        severity="high",
        description=(
            "The ruleset default policy is allow, so traffic that matches no rule is "
            "permitted instead of denied."
        ),
        remediation="Set default_policy to 'deny' and add explicit allow rules for needed traffic.",
        security_severity="8.0",
        tags=("security", "firewall", "default-policy"),
    ),
    Rule(
        id="FW-003",
        title="Shadowed rule (never reached)",
        severity="high",
        description=(
            "An earlier rule covers the full source, destination, port and protocol "
            "space of this rule. First match wins, so this rule can never take effect."
        ),
        remediation="Remove the shadowed rule or reorder the rules so the intended rule is reached first.",
        security_severity="7.5",
        tags=("security", "firewall", "rule-shadowing"),
    ),
    Rule(
        id="FW-004",
        title="Partially shadowed rule",
        severity="medium",
        description=(
            "An earlier rule overlaps part of this allow rule's traffic, so only the "
            "uncovered part of the rule takes effect."
        ),
        remediation="Merge, reorder or narrow the overlapping rules so each rule has one clear purpose.",
        security_severity="5.5",
        tags=("security", "firewall", "rule-shadowing"),
    ),
    Rule(
        id="FW-005",
        title="Duplicate rule",
        severity="medium",
        description=(
            "A previous rule has the same action, source, destination, port and protocol. "
            "The duplicate adds no coverage and makes the ruleset harder to audit."
        ),
        remediation="Delete the duplicate rule.",
        security_severity="5.0",
        tags=("security", "firewall", "hygiene"),
    ),
    Rule(
        id="FW-006",
        title="Sensitive port open to any or broad source",
        severity="high",
        description=(
            "An allow rule exposes a sensitive port (22, 23, 1433, 3306, 3389, 5432, "
            "6379 or 27017) to any source or to a broad network (/8 or wider for IPv4, "
            "/16 or wider for IPv6)."
        ),
        remediation=(
            "Restrict the source to named admin networks or jump hosts, and require a "
            "VPN or zero-trust gateway for management ports."
        ),
        security_severity="8.0",
        tags=("security", "firewall", "exposure"),
    ),
    Rule(
        id="FW-007",
        title="Telnet allowed",
        severity="high",
        description="An allow rule permits TCP port 23 (Telnet), which sends credentials in clear text.",
        remediation="Remove the rule and use SSH (port 22) behind a restricted source list or a bastion.",
        security_severity="7.5",
        tags=("security", "firewall", "cleartext"),
    ),
    Rule(
        id="FW-008",
        title="SMB allowed from any or public source",
        severity="high",
        description=(
            "An allow rule permits TCP port 445 (SMB) from any source or from at least "
            "one non-private network, which exposes file sharing to the internet or to "
            "untrusted networks."
        ),
        remediation="Limit SMB to specific internal admin or file-server subnets and block it at the edge.",
        security_severity="7.5",
        tags=("security", "firewall", "smb", "exposure"),
    ),
    Rule(
        id="FW-009",
        title="Allow rule without logging",
        severity="low",
        description="An allow rule has logging disabled, so accepted traffic cannot be traced during an incident.",
        remediation="Set log to true on allow rules, or enable flow logging on the firewall.",
        security_severity="3.0",
        tags=("security", "firewall", "logging"),
    ),
    Rule(
        id="FW-010",
        title="Overly broad port range to or from any",
        severity="medium",
        description=(
            "An allow rule covers more than 1000 ports (or any port) and uses any as "
            "source or destination, which opens a wide attack surface."
        ),
        remediation="Replace the wide range with the exact ports the service listens on.",
        security_severity="6.0",
        tags=("security", "firewall", "least-privilege"),
    ),
    Rule(
        id="FW-011",
        title="Implicit default deny is not logged",
        severity="low",
        description=(
            "The default policy is deny, but the ruleset has no explicit deny-all rule "
            "with logging, so denied traffic leaves no log entry."
        ),
        remediation="Add a final deny-all rule with log set to true so blocked traffic is logged.",
        security_severity="2.5",
        tags=("security", "firewall", "logging"),
    ),
    Rule(
        id="FW-012",
        title="Rule has no name",
        severity="low",
        description="A rule has no name or description, which makes reviews and incident analysis slower.",
        remediation="Give every rule a short name that states its purpose, such as 'https-to-payments'.",
        security_severity="2.0",
        tags=("security", "firewall", "hygiene"),
    ),
    Rule(
        id="FW-013",
        title="Deny rule without logging",
        severity="low",
        description="A deny rule has logging disabled, so blocked traffic is invisible in the logs.",
        remediation="Set log to true on deny rules that protect sensitive services.",
        security_severity="3.0",
        tags=("security", "firewall", "logging"),
    ),
    Rule(
        id="FW-014",
        title="Allow from any source",
        severity="medium",
        description="An allow rule accepts traffic from any source address, including the internet.",
        remediation="Replace 'any' with the specific networks or proxies that need access.",
        security_severity="6.0",
        tags=("security", "firewall", "exposure"),
    ),
    Rule(
        id="FW-015",
        title="Allow to any destination",
        severity="medium",
        description="An allow rule permits traffic to any destination address, which is wider than most services need.",
        remediation="Replace 'any' with the destination networks or hosts that receive the traffic.",
        security_severity="5.5",
        tags=("security", "firewall", "least-privilege"),
    ),
)

RULES_BY_ID: dict[str, Rule] = {rule.id: rule for rule in RULES}


def _finding(
    rule_id: str,
    file: str,
    index: int,
    name: str,
    detail: str,
    evidence: dict[str, object],
) -> Finding:
    meta = RULES_BY_ID[rule_id]
    return Finding(
        rule_id=meta.id,
        severity=meta.severity,
        file=file,
        rule_index=index,
        rule_name=name,
        title=meta.title,
        detail=detail,
        remediation=meta.remediation,
        evidence=evidence,
    )


def _rule_finding(
    rule_id: str,
    file: str,
    rule,
    detail: str,
    evidence: dict[str, object],
) -> Finding:
    return _finding(rule_id, file, rule.index, rule.name, detail, evidence)


def _ruleset_finding(
    rule_id: str,
    file: str,
    detail: str,
    evidence: dict[str, object],
) -> Finding:
    return _finding(rule_id, file, -1, "default policy", detail, evidence)


def evaluate_ruleset(ruleset: Ruleset, file: str) -> list[Finding]:
    """Evaluate one ruleset and return all findings in rule catalog order."""
    from .matching import (
        is_broad,
        is_public,
        port_contains,
        port_width,
        rule_covers,
        rule_overlaps,
        same_match,
    )

    findings: list[Finding] = []
    rules = ruleset.rules
    count = len(rules)

    if ruleset.default_policy == "allow":
        findings.append(
            _ruleset_finding(
                "FW-002",
                file,
                f"Default policy is allow, so traffic that matches none of the {count} "
                "rule(s) is permitted.",
                {"default_policy": "allow", "rule_count": count},
            )
        )
    else:
        explicit_deny_all = any(
            rule.action == "deny"
            and rule.sources.any
            and rule.destinations.any
            and rule.ports.any
            and rule.protocols == ALL_PROTOCOLS
            for rule in rules
        )
        if not explicit_deny_all:
            findings.append(
                _ruleset_finding(
                    "FW-011",
                    file,
                    "Default policy is deny, but no explicit deny-all rule exists, so "
                    "blocked traffic is not logged.",
                    {"default_policy": "deny", "explicit_deny_all": False},
                )
            )

    for index, rule in enumerate(rules):
        duplicate = None
        full_shadow = None
        partial = None
        for earlier in rules[:index]:
            if same_match(earlier, rule) and earlier.action == rule.action:
                duplicate = earlier
                break
            if rule_covers(earlier, rule):
                if full_shadow is None:
                    full_shadow = earlier
            elif rule.action == "allow" and partial is None and rule_overlaps(earlier, rule):
                partial = earlier

        if duplicate is not None:
            findings.append(
                _rule_finding(
                    "FW-005",
                    file,
                    rule,
                    f"Repeats rule {duplicate.index} ({duplicate.name}) with the same "
                    "action and match criteria.",
                    {
                        "duplicate_of": duplicate.index,
                        "duplicate_name": duplicate.name,
                        "action": rule.action,
                    },
                )
            )
        elif full_shadow is not None:
            findings.append(
                _rule_finding(
                    "FW-003",
                    file,
                    rule,
                    f"Can never match: earlier rule {full_shadow.index} "
                    f"({full_shadow.name}, {full_shadow.action}) covers all of its "
                    "source, destination, port and protocol space.",
                    {
                        "shadowed_by": full_shadow.index,
                        "shadowed_by_name": full_shadow.name,
                        "shadowed_by_action": full_shadow.action,
                    },
                )
            )
        elif partial is not None:
            findings.append(
                _rule_finding(
                    "FW-004",
                    file,
                    rule,
                    f"Earlier rule {partial.index} ({partial.name}, {partial.action}) "
                    "overlaps part of this allow rule's traffic.",
                    {
                        "overlaps_rule": partial.index,
                        "overlaps_name": partial.name,
                        "overlaps_action": partial.action,
                    },
                )
            )

        if (
            rule.action == "allow"
            and rule.sources.any
            and rule.destinations.any
            and rule.ports.any
            and rule.protocols == ALL_PROTOCOLS
        ):
            findings.append(
                _rule_finding(
                    "FW-001",
                    file,
                    rule,
                    "Allows every protocol from any source to any destination on all ports.",
                    {
                        "action": "allow",
                        "source": "any",
                        "destination": "any",
                        "port": "any",
                        "protocol": "any",
                    },
                )
            )

        if rule.action == "allow" and (rule.sources.any or is_broad(rule.sources)):
            matched_ports = [port for port in SENSITIVE_PORTS if port_contains(rule.ports, port)]
            if matched_ports:
                findings.append(
                    _rule_finding(
                        "FW-006",
                        file,
                        rule,
                        f"Exposes sensitive port(s) {', '.join(str(p) for p in matched_ports)} "
                        f"to any or broad source.",
                        {"matched_ports": matched_ports, "source_broad": True},
                    )
                )

        if (
            rule.action == "allow"
            and "tcp" in rule.protocols
            and port_contains(rule.ports, 23)
        ):
            findings.append(
                _rule_finding(
                    "FW-007",
                    file,
                    rule,
                    "Allows TCP port 23 (Telnet), which sends credentials without encryption.",
                    {"port": 23, "protocol": "tcp"},
                )
            )

        if (
            rule.action == "allow"
            and "tcp" in rule.protocols
            and port_contains(rule.ports, 445)
            and (rule.sources.any or is_public(rule.sources))
        ):
            findings.append(
                _rule_finding(
                    "FW-008",
                    file,
                    rule,
                    "Allows TCP port 445 (SMB) from any or a non-private source network.",
                    {"port": 445, "protocol": "tcp", "source_public": True},
                )
            )

        if rule.action == "allow" and not rule.log:
            findings.append(
                _rule_finding(
                    "FW-009",
                    file,
                    rule,
                    "Allow rule has log set to false, so accepted traffic is not logged.",
                    {"log": False},
                )
            )

        if (
            rule.action == "allow"
            and (rule.ports.any or port_width(rule.ports) > 1000)
            and (rule.sources.any or rule.destinations.any)
        ):
            span = "any" if rule.ports.any else str(port_width(rule.ports))
            findings.append(
                _rule_finding(
                    "FW-010",
                    file,
                    rule,
                    f"Allow rule covers {span} ports with any as source or destination.",
                    {
                        "port_count": "any" if rule.ports.any else port_width(rule.ports),
                        "source_any": rule.sources.any,
                        "destination_any": rule.destinations.any,
                    },
                )
            )

        if not rule.has_name:
            findings.append(
                _rule_finding(
                    "FW-012",
                    file,
                    rule,
                    "Rule has no name, which makes audits and incident response slower.",
                    {"index": rule.index},
                )
            )

        if rule.action == "deny" and not rule.log:
            findings.append(
                _rule_finding(
                    "FW-013",
                    file,
                    rule,
                    "Deny rule has log set to false, so blocked traffic is not logged.",
                    {"log": False},
                )
            )

        if rule.action == "allow" and rule.sources.any:
            findings.append(
                _rule_finding(
                    "FW-014",
                    file,
                    rule,
                    "Allow rule accepts traffic from any source address.",
                    {"source": "any"},
                )
            )

        if rule.action == "allow" and rule.destinations.any:
            findings.append(
                _rule_finding(
                    "FW-015",
                    file,
                    rule,
                    "Allow rule permits traffic to any destination address.",
                    {"destination": "any"},
                )
            )

    return findings
