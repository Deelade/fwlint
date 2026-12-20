"""Shared helpers for the fwlint test suite."""

from fwlint.engine import parse_ruleset
from fwlint.rules import evaluate_ruleset


def rule(
    action="allow",
    source="10.0.0.0/8",
    destination="10.1.0.0/16",
    port="443",
    protocol="tcp",
    log=True,
    name="r",
):
    """Build a valid raw rule dict with overridable fields."""
    data = {"action": action, "source": source, "destination": destination, "port": port, "protocol": protocol, "log": log}
    if name is not None:
        data["name"] = name
    return data


def ruleset_doc(rules, default_policy="deny", name="test"):
    return {"name": name, "default_policy": default_policy, "rules": rules}


def findings_for(rules, default_policy="deny", name="test", file="test.json"):
    parsed = parse_ruleset(ruleset_doc(rules, default_policy, name), file)
    return evaluate_ruleset(parsed, file)


def ids(findings):
    return [finding.rule_id for finding in findings]


def ids_on(findings, index):
    """Rule IDs reported for one rule index, in order."""
    return [finding.rule_id for finding in findings if finding.rule_index == index]


def ruleset_ids(findings):
    """Rule IDs reported at ruleset level (index -1)."""
    return [finding.rule_id for finding in findings if finding.rule_index == -1]
