"""Tests for the FW-001 to FW-015 rule catalog on individual rules."""

import unittest

from fwlint.rules import RULES, RULES_BY_ID
from tests.support import findings_for, ids_on, rule, ruleset_ids

ALL_IDS = [f"FW-{number:03d}" for number in range(1, 16)]


class CatalogTests(unittest.TestCase):
    def test_catalog_has_fifteen_rules(self):
        self.assertEqual([r.id for r in RULES], ALL_IDS)

    def test_ids_unique(self):
        self.assertEqual(len({r.id for r in RULES}), 15)

    def test_rules_by_id_matches(self):
        self.assertEqual(sorted(RULES_BY_ID), sorted(ALL_IDS))

    def test_severities_are_valid(self):
        for rule_meta in RULES:
            with self.subTest(rule=rule_meta.id):
                self.assertIn(rule_meta.severity, ("critical", "high", "medium", "low"))

    def test_every_rule_has_text_and_metadata(self):
        for rule_meta in RULES:
            with self.subTest(rule=rule_meta.id):
                self.assertTrue(rule_meta.title)
                self.assertTrue(rule_meta.description)
                self.assertTrue(rule_meta.remediation)
                self.assertTrue(rule_meta.security_severity)
                self.assertIn("firewall", rule_meta.tags)

    def test_expected_severities(self):
        expected = {
            "FW-001": "critical",
            "FW-002": "high",
            "FW-003": "high",
            "FW-004": "medium",
            "FW-005": "medium",
            "FW-006": "high",
            "FW-007": "high",
            "FW-008": "high",
            "FW-009": "low",
            "FW-010": "medium",
            "FW-011": "low",
            "FW-012": "low",
            "FW-013": "low",
            "FW-014": "medium",
            "FW-015": "medium",
        }
        self.assertEqual({r.id: r.severity for r in RULES}, expected)


class AllowAnyAnyTests(unittest.TestCase):
    def test_full_any_rule_triggers_fw001(self):
        findings = findings_for([rule(source="any", destination="any", port="any", protocol="any")])
        self.assertIn("FW-001", ids_on(findings, 0))

    def test_restricted_protocol_does_not_trigger_fw001(self):
        findings = findings_for([rule(source="any", destination="any", port="any", protocol="tcp")])
        self.assertNotIn("FW-001", ids_on(findings, 0))

    def test_restricted_port_does_not_trigger_fw001(self):
        findings = findings_for([rule(source="any", destination="any", port="80", protocol="any")])
        self.assertNotIn("FW-001", ids_on(findings, 0))

    def test_restricted_source_does_not_trigger_fw001(self):
        findings = findings_for([rule(source="10.0.0.0/8", destination="any", port="any", protocol="any")])
        self.assertNotIn("FW-001", ids_on(findings, 0))

    def test_restricted_destination_does_not_trigger_fw001(self):
        findings = findings_for([rule(source="any", destination="10.0.0.0/8", port="any", protocol="any")])
        self.assertNotIn("FW-001", ids_on(findings, 0))

    def test_deny_any_does_not_trigger_fw001(self):
        findings = findings_for([rule(action="deny", source="any", destination="any", port="any", protocol="any")])
        self.assertNotIn("FW-001", ids_on(findings, 0))

    def test_finding_fields(self):
        findings = findings_for([rule(name="open", source="any", destination="any", port="any", protocol="any", log=True)])
        finding = [f for f in findings if f.rule_id == "FW-001"][0]
        self.assertEqual(finding.rule_index, 0)
        self.assertEqual(finding.rule_name, "open")
        self.assertEqual(finding.severity, "critical")
        self.assertIn("source", finding.evidence)
        data = finding.to_dict()
        for key in ("rule_id", "severity", "file", "rule_index", "rule_name", "title", "detail", "remediation", "evidence"):
            self.assertIn(key, data)


class DefaultPolicyTests(unittest.TestCase):
    def test_default_allow_triggers_fw002(self):
        findings = findings_for([], default_policy="allow")
        self.assertIn("FW-002", ruleset_ids(findings))

    def test_default_deny_does_not_trigger_fw002(self):
        findings = findings_for([], default_policy="deny")
        self.assertNotIn("FW-002", ruleset_ids(findings))

    def test_fw002_evidence(self):
        findings = findings_for([rule()], default_policy="allow")
        finding = [f for f in findings if f.rule_id == "FW-002"][0]
        self.assertEqual(finding.rule_index, -1)
        self.assertEqual(finding.evidence["default_policy"], "allow")
        self.assertEqual(finding.evidence["rule_count"], 1)


class ImplicitDenyLoggingTests(unittest.TestCase):
    def test_default_deny_without_explicit_rule_triggers_fw011(self):
        findings = findings_for([rule()], default_policy="deny")
        self.assertIn("FW-011", ruleset_ids(findings))

    def test_explicit_deny_all_suppresses_fw011(self):
        rules = [
            rule(),
            rule(action="deny", source="any", destination="any", port="any", protocol="any", log=True, name="deny-all"),
        ]
        findings = findings_for(rules, default_policy="deny")
        self.assertNotIn("FW-011", ruleset_ids(findings))

    def test_explicit_deny_all_unlogged_still_suppresses_fw011(self):
        rules = [
            rule(action="deny", source="any", destination="any", port="any", protocol="any", log=False, name="deny-all")
        ]
        findings = findings_for(rules, default_policy="deny")
        self.assertNotIn("FW-011", ruleset_ids(findings))
        self.assertIn("FW-013", ids_on(findings, 0))

    def test_narrow_deny_does_not_suppress_fw011(self):
        rules = [rule(action="deny", source="any", destination="any", port="23", protocol="tcp", log=True, name="deny-telnet")]
        findings = findings_for(rules, default_policy="deny")
        self.assertIn("FW-011", ruleset_ids(findings))

    def test_default_allow_does_not_trigger_fw011(self):
        findings = findings_for([], default_policy="allow")
        self.assertNotIn("FW-011", ruleset_ids(findings))

    def test_empty_deny_ruleset_triggers_fw011(self):
        findings = findings_for([], default_policy="deny")
        self.assertIn("FW-011", ruleset_ids(findings))


class SensitivePortTests(unittest.TestCase):
    def test_each_sensitive_port_from_any(self):
        for port in (22, 23, 1433, 3306, 3389, 5432, 6379, 27017):
            with self.subTest(port=port):
                findings = findings_for([rule(source="any", port=str(port))])
                self.assertIn("FW-006", ids_on(findings, 0))

    def test_sensitive_port_from_broad_v4(self):
        findings = findings_for([rule(source="10.0.0.0/8", port="22")])
        self.assertIn("FW-006", ids_on(findings, 0))

    def test_sensitive_port_from_broad_v4_supernet(self):
        findings = findings_for([rule(source="0.0.0.0/0", port="22")])
        self.assertIn("FW-006", ids_on(findings, 0))

    def test_sensitive_port_from_narrow_source_is_clean(self):
        findings = findings_for([rule(source="10.0.0.0/9", port="22")])
        self.assertNotIn("FW-006", ids_on(findings, 0))

    def test_sensitive_port_from_public_slash24_is_clean(self):
        findings = findings_for([rule(source="198.51.100.0/24", port="22")])
        self.assertNotIn("FW-006", ids_on(findings, 0))

    def test_non_sensitive_ports_are_clean(self):
        for port in (80, 443, 53, 8080, 8443):
            with self.subTest(port=port):
                findings = findings_for([rule(source="any", port=str(port))])
                self.assertNotIn("FW-006", ids_on(findings, 0))

    def test_range_containing_sensitive_port(self):
        findings = findings_for([rule(source="any", port="20-25")])
        self.assertIn("FW-006", ids_on(findings, 0))

    def test_port_list_containing_sensitive_ports(self):
        findings = findings_for([rule(source="10.0.0.0/8", port="80,443,3389,8080")])
        fw006 = [f for f in findings if f.rule_id == "FW-006"]
        self.assertEqual(len(fw006), 1)
        self.assertEqual(fw006[0].evidence["matched_ports"], [3389])

    def test_ipv6_broad_source(self):
        findings = findings_for([rule(source="2001:db8::/16", port="22")])
        self.assertIn("FW-006", ids_on(findings, 0))

    def test_ipv6_narrow_source_is_clean(self):
        findings = findings_for([rule(source="2001:db8::/17", port="22")])
        self.assertNotIn("FW-006", ids_on(findings, 0))

    def test_deny_does_not_trigger_fw006(self):
        findings = findings_for([rule(action="deny", source="any", port="22")])
        self.assertNotIn("FW-006", ids_on(findings, 0))

    def test_mixed_list_with_broad_network_triggers_fw006(self):
        findings = findings_for([rule(source="10.0.0.0/8,192.168.1.0/24", port="22")])
        self.assertIn("FW-006", ids_on(findings, 0))

    def test_evidence_lists_all_matched_ports(self):
        findings = findings_for([rule(source="any", port="22,23,3306,443")])
        fw006 = [f for f in findings if f.rule_id == "FW-006"][0]
        self.assertEqual(fw006.evidence["matched_ports"], [22, 23, 3306])


class TelnetTests(unittest.TestCase):
    def test_telnet_tcp_allowed(self):
        findings = findings_for([rule(source="10.0.0.0/24", port="23", protocol="tcp")])
        self.assertIn("FW-007", ids_on(findings, 0))

    def test_telnet_in_port_list(self):
        findings = findings_for([rule(source="10.0.0.0/24", port="22,23", protocol="tcp")])
        self.assertIn("FW-007", ids_on(findings, 0))

    def test_telnet_in_range(self):
        findings = findings_for([rule(source="10.0.0.0/24", port="20-30", protocol="tcp")])
        self.assertIn("FW-007", ids_on(findings, 0))

    def test_telnet_any_protocol_includes_tcp(self):
        findings = findings_for([rule(source="10.0.0.0/24", port="23", protocol="any")])
        self.assertIn("FW-007", ids_on(findings, 0))

    def test_telnet_udp_only_not_flagged(self):
        findings = findings_for([rule(source="10.0.0.0/24", port="23", protocol="udp")])
        self.assertNotIn("FW-007", ids_on(findings, 0))

    def test_telnet_deny_not_flagged(self):
        findings = findings_for([rule(action="deny", source="any", port="23", protocol="tcp")])
        self.assertNotIn("FW-007", ids_on(findings, 0))

    def test_ssh_port_not_flagged_as_telnet(self):
        findings = findings_for([rule(source="10.0.0.0/24", port="22", protocol="tcp")])
        self.assertNotIn("FW-007", ids_on(findings, 0))


class SmbTests(unittest.TestCase):
    def test_smb_from_any(self):
        findings = findings_for([rule(source="any", port="445")])
        self.assertIn("FW-008", ids_on(findings, 0))

    def test_smb_from_public_network(self):
        findings = findings_for([rule(source="198.51.100.0/24", port="445")])
        self.assertIn("FW-008", ids_on(findings, 0))

    def test_smb_from_private_network_is_clean(self):
        findings = findings_for([rule(source="10.0.0.0/8", port="445")])
        self.assertNotIn("FW-008", ids_on(findings, 0))

    def test_smb_in_range_from_public(self):
        findings = findings_for([rule(source="203.0.113.0/24", port="440-450")])
        self.assertIn("FW-008", ids_on(findings, 0))

    def test_smb_udp_only_not_flagged(self):
        findings = findings_for([rule(source="any", port="445", protocol="udp")])
        self.assertNotIn("FW-008", ids_on(findings, 0))

    def test_smb_deny_not_flagged(self):
        findings = findings_for([rule(action="deny", source="any", port="445")])
        self.assertNotIn("FW-008", ids_on(findings, 0))

    def test_mixed_private_public_source_is_public(self):
        findings = findings_for([rule(source="10.0.0.0/8,203.0.113.0/24", port="445")])
        self.assertIn("FW-008", ids_on(findings, 0))

    def test_other_port_from_public_not_flagged(self):
        findings = findings_for([rule(source="198.51.100.0/24", port="446")])
        self.assertNotIn("FW-008", ids_on(findings, 0))


class LoggingRuleTests(unittest.TestCase):
    def test_allow_without_log_triggers_fw009(self):
        findings = findings_for([rule(log=False)])
        self.assertIn("FW-009", ids_on(findings, 0))

    def test_allow_with_log_is_clean(self):
        findings = findings_for([rule(log=True)])
        self.assertNotIn("FW-009", ids_on(findings, 0))

    def test_deny_without_log_does_not_trigger_fw009(self):
        findings = findings_for([rule(action="deny", log=False)])
        self.assertNotIn("FW-009", ids_on(findings, 0))

    def test_deny_without_log_triggers_fw013(self):
        findings = findings_for([rule(action="deny", log=False)])
        self.assertIn("FW-013", ids_on(findings, 0))

    def test_deny_with_log_is_clean(self):
        findings = findings_for([rule(action="deny", log=True)])
        self.assertNotIn("FW-013", ids_on(findings, 0))

    def test_allow_without_log_does_not_trigger_fw013(self):
        findings = findings_for([rule(action="allow", log=False)])
        self.assertNotIn("FW-013", ids_on(findings, 0))


class BroadPortRangeTests(unittest.TestCase):
    def test_any_port_with_any_source_triggers_fw010(self):
        findings = findings_for([rule(source="any", destination="10.1.0.0/16", port="any", protocol="tcp")])
        self.assertIn("FW-010", ids_on(findings, 0))

    def test_any_port_with_any_destination_triggers_fw010(self):
        findings = findings_for([rule(source="10.0.0.0/8", destination="any", port="any", protocol="tcp")])
        self.assertIn("FW-010", ids_on(findings, 0))

    def test_1001_ports_triggers_fw010(self):
        findings = findings_for([rule(source="any", port="1-1001", protocol="tcp")])
        self.assertIn("FW-010", ids_on(findings, 0))

    def test_exactly_1000_ports_is_clean(self):
        findings = findings_for([rule(source="any", port="1-1000", protocol="tcp")])
        self.assertNotIn("FW-010", ids_on(findings, 0))

    def test_any_port_without_any_address_is_clean(self):
        findings = findings_for([rule(source="10.0.0.0/8", destination="10.1.0.0/16", port="any", protocol="tcp")])
        self.assertNotIn("FW-010", ids_on(findings, 0))

    def test_wide_range_without_any_address_is_clean(self):
        findings = findings_for([rule(source="10.0.0.0/8", destination="10.1.0.0/16", port="1-2000", protocol="tcp")])
        self.assertNotIn("FW-010", ids_on(findings, 0))

    def test_deny_wide_range_not_flagged(self):
        findings = findings_for([rule(action="deny", source="any", destination="any", port="any", protocol="any")])
        self.assertNotIn("FW-010", ids_on(findings, 0))

    def test_fw010_evidence_port_count(self):
        findings = findings_for([rule(source="any", destination="any", port="1-2000", protocol="tcp")])
        fw010 = [f for f in findings if f.rule_id == "FW-010"][0]
        self.assertEqual(fw010.evidence["port_count"], 2000)
        self.assertTrue(fw010.evidence["source_any"])


class UnnamedRuleTests(unittest.TestCase):
    def test_missing_name_triggers_fw012(self):
        findings = findings_for([rule(name=None)])
        self.assertIn("FW-012", ids_on(findings, 0))

    def test_blank_name_triggers_fw012(self):
        findings = findings_for([rule(name="   ")])
        self.assertIn("FW-012", ids_on(findings, 0))

    def test_named_rule_clean(self):
        findings = findings_for([rule(name="https")])
        self.assertNotIn("FW-012", ids_on(findings, 0))

    def test_unnamed_rule_gets_generated_name(self):
        findings = findings_for([rule(name=None), rule(name=None)])
        fw012 = [f for f in findings if f.rule_id == "FW-012"]
        self.assertEqual([f.rule_name for f in fw012], ["rule-0", "rule-1"])

    def test_deny_rule_without_name_also_flagged(self):
        findings = findings_for([rule(action="deny", name=None)])
        self.assertIn("FW-012", ids_on(findings, 0))


class AnyAddressAllowTests(unittest.TestCase):
    def test_allow_from_any_triggers_fw014(self):
        findings = findings_for([rule(source="any", destination="10.1.0.0/16", port="443")])
        self.assertIn("FW-014", ids_on(findings, 0))

    def test_allow_from_cidr_does_not_trigger_fw014(self):
        findings = findings_for([rule(source="0.0.0.0/0", destination="10.1.0.0/16", port="443")])
        self.assertNotIn("FW-014", ids_on(findings, 0))

    def test_deny_from_any_does_not_trigger_fw014(self):
        findings = findings_for([rule(action="deny", source="any", destination="10.1.0.0/16", port="443")])
        self.assertNotIn("FW-014", ids_on(findings, 0))

    def test_allow_to_any_triggers_fw015(self):
        findings = findings_for([rule(source="10.0.0.0/8", destination="any", port="443")])
        self.assertIn("FW-015", ids_on(findings, 0))

    def test_allow_to_cidr_does_not_trigger_fw015(self):
        findings = findings_for([rule(source="10.0.0.0/8", destination="0.0.0.0/0", port="443")])
        self.assertNotIn("FW-015", ids_on(findings, 0))

    def test_deny_to_any_does_not_trigger_fw015(self):
        findings = findings_for([rule(action="deny", source="10.0.0.0/8", destination="any", port="443")])
        self.assertNotIn("FW-015", ids_on(findings, 0))

    def test_ssh_from_any_gets_fw006_and_fw014(self):
        findings = findings_for([rule(source="any", destination="10.0.0.10/32", port="22")])
        found = ids_on(findings, 0)
        self.assertIn("FW-006", found)
        self.assertIn("FW-014", found)
        self.assertNotIn("FW-007", found)
        self.assertNotIn("FW-008", found)


if __name__ == "__main__":
    unittest.main()
