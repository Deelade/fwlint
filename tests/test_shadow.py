"""Tests for duplicate, shadowed and partially shadowed rule detection."""

import unittest

from tests.support import findings_for, ids_on, rule


class DuplicateRuleTests(unittest.TestCase):
    def test_exact_duplicate_reports_fw005(self):
        findings = findings_for([rule(name="a"), rule(name="b")])
        self.assertIn("FW-005", ids_on(findings, 1))
        self.assertNotIn("FW-003", ids_on(findings, 1))

    def test_first_rule_is_not_duplicate(self):
        findings = findings_for([rule(name="a"), rule(name="b")])
        self.assertEqual(ids_on(findings, 0), [])

    def test_duplicate_evidence(self):
        findings = findings_for([rule(name="a"), rule(name="b")])
        fw005 = [f for f in findings if f.rule_id == "FW-005"][0]
        self.assertEqual(fw005.evidence["duplicate_of"], 0)
        self.assertEqual(fw005.evidence["duplicate_name"], "a")

    def test_duplicate_ignores_log_flag(self):
        findings = findings_for([rule(name="a", log=True), rule(name="b", log=False)])
        self.assertIn("FW-005", ids_on(findings, 1))

    def test_duplicate_ignores_name(self):
        findings = findings_for([rule(name="a"), rule(name="totally-different")])
        self.assertIn("FW-005", ids_on(findings, 1))

    def test_duplicate_equivalent_port_order(self):
        findings = findings_for([rule(name="a", port="80,443"), rule(name="b", port="443,80")])
        self.assertIn("FW-005", ids_on(findings, 1))

    def test_same_match_opposite_action_is_shadow_not_duplicate(self):
        findings = findings_for([rule(action="allow", name="a"), rule(action="deny", name="b")])
        found = ids_on(findings, 1)
        self.assertIn("FW-003", found)
        self.assertNotIn("FW-005", found)

    def test_different_port_is_not_duplicate(self):
        findings = findings_for([rule(name="a", port="80"), rule(name="b", port="443")])
        self.assertNotIn("FW-005", ids_on(findings, 1))

    def test_different_action_and_match_is_not_duplicate(self):
        findings = findings_for([rule(action="allow", source="10.0.0.0/8", name="a"), rule(action="deny", source="192.168.0.0/16", name="b")])
        self.assertNotIn("FW-005", ids_on(findings, 1))


class FullShadowTests(unittest.TestCase):
    def test_narrower_subnet_rule_is_shadowed(self):
        rules = [
            rule(source="10.0.0.0/8", name="wide"),
            rule(source="10.1.0.0/16", name="narrow"),
        ]
        findings = findings_for(rules)
        self.assertIn("FW-003", ids_on(findings, 1))

    def test_broader_later_rule_is_not_shadowed_by_earlier_narrow(self):
        rules = [
            rule(source="10.1.0.0/16", name="narrow"),
            rule(source="10.0.0.0/8", name="wide"),
        ]
        findings = findings_for(rules)
        self.assertNotIn("FW-003", ids_on(findings, 1))

    def test_port_subset_is_shadowed(self):
        rules = [rule(port="80,443", name="web"), rule(port="443", name="tls")]
        findings = findings_for(rules)
        self.assertIn("FW-003", ids_on(findings, 1))

    def test_port_range_covers_single(self):
        rules = [rule(port="20-1024", name="range"), rule(port="22", name="ssh")]
        findings = findings_for(rules)
        self.assertIn("FW-003", ids_on(findings, 1))

    def test_disjoint_port_not_shadowed(self):
        rules = [rule(port="443", name="a"), rule(port="80", name="b")]
        findings = findings_for(rules)
        self.assertNotIn("FW-003", ids_on(findings, 1))

    def test_protocol_any_covers_tcp(self):
        rules = [rule(protocol="any", name="a"), rule(protocol="tcp", name="b")]
        findings = findings_for(rules)
        self.assertIn("FW-003", ids_on(findings, 1))

    def test_protocol_tcp_does_not_cover_any(self):
        rules = [rule(protocol="tcp", name="a"), rule(protocol="any", name="b")]
        findings = findings_for(rules)
        self.assertNotIn("FW-003", ids_on(findings, 1))

    def test_protocol_disjoint_not_shadowed(self):
        rules = [rule(protocol="tcp", name="a"), rule(protocol="udp", name="b")]
        findings = findings_for(rules)
        self.assertNotIn("FW-003", ids_on(findings, 1))

    def test_destination_subset_is_shadowed(self):
        rules = [
            rule(destination="10.0.0.0/8", name="a"),
            rule(destination="10.5.0.0/16", name="b"),
        ]
        findings = findings_for(rules)
        self.assertIn("FW-003", ids_on(findings, 1))

    def test_disjoint_destination_not_shadowed(self):
        rules = [
            rule(destination="10.1.0.0/16", name="a"),
            rule(destination="10.2.0.0/16", name="b"),
        ]
        findings = findings_for(rules)
        self.assertNotIn("FW-003", ids_on(findings, 1))

    def test_deny_shadows_later_allow(self):
        rules = [
            rule(action="deny", source="any", destination="any", port="any", protocol="any", log=True, name="deny-all"),
            rule(action="allow", source="10.0.0.0/8", name="late-allow"),
        ]
        findings = findings_for(rules)
        self.assertIn("FW-003", ids_on(findings, 1))
        fw003 = [f for f in findings if f.rule_id == "FW-003"][0]
        self.assertEqual(fw003.evidence["shadowed_by_action"], "deny")

    def test_allow_shadows_later_deny(self):
        rules = [
            rule(action="allow", source="any", destination="any", port="any", protocol="any", log=True, name="allow-all"),
            rule(action="deny", source="10.0.0.0/24", port="22", log=True, name="late-deny"),
        ]
        findings = findings_for(rules)
        self.assertIn("FW-003", ids_on(findings, 1))
        fw003 = [f for f in findings if f.rule_id == "FW-003"][0]
        self.assertEqual(fw003.evidence["shadowed_by_action"], "allow")

    def test_any_source_covers_specific(self):
        rules = [rule(source="any", name="a"), rule(source="192.168.1.0/24", name="b")]
        findings = findings_for(rules)
        self.assertIn("FW-003", ids_on(findings, 1))

    def test_union_of_earlier_rules_does_not_count_as_shadow(self):
        rules = [
            rule(source="10.0.0.0/9", name="a"),
            rule(source="10.128.0.0/9", name="b"),
            rule(source="10.0.0.0/8", name="c"),
        ]
        findings = findings_for(rules)
        self.assertNotIn("FW-003", ids_on(findings, 2))

    def test_shadow_reports_earliest_full_cover(self):
        rules = [
            rule(source="10.0.0.0/8", name="first"),
            rule(source="10.0.0.0/9", name="second"),
            rule(source="10.1.0.0/16", name="third"),
        ]
        findings = findings_for(rules)
        fw003 = [f for f in findings if f.rule_id == "FW-003"]
        self.assertEqual(fw003[0].evidence["shadowed_by"], 0)

    def test_shadow_rule_does_not_get_partial_finding(self):
        rules = [rule(source="10.0.0.0/8", name="wide"), rule(source="10.1.0.0/16", name="narrow")]
        findings = findings_for(rules)
        self.assertNotIn("FW-004", ids_on(findings, 1))

    def test_separate_rule_indices(self):
        rules = [
            rule(source="10.0.0.0/8", name="a"),
            rule(source="10.0.0.0/8", name="b"),
            rule(source="10.0.0.0/8", name="c"),
        ]
        findings = findings_for(rules)
        self.assertEqual(ids_on(findings, 1).count("FW-005"), 1)
        self.assertEqual(ids_on(findings, 2).count("FW-005"), 1)


class PartialShadowTests(unittest.TestCase):
    def test_partial_port_overlap(self):
        rules = [
            rule(port="80,443", name="web"),
            rule(port="20-1024", name="admin-range"),
        ]
        findings = findings_for(rules)
        self.assertIn("FW-004", ids_on(findings, 1))

    def test_partial_source_overlap(self):
        rules = [
            rule(source="10.0.0.0/8", name="a"),
            rule(source="10.0.0.0/7", name="b"),
        ]
        findings = findings_for(rules)
        self.assertIn("FW-004", ids_on(findings, 1))

    def test_partial_protocol_overlap(self):
        rules = [
            rule(protocol="tcp", name="a"),
            rule(protocol="any", name="b"),
        ]
        findings = findings_for(rules)
        self.assertIn("FW-004", ids_on(findings, 1))

    def test_no_overlap_no_partial(self):
        rules = [
            rule(source="10.0.0.0/8", name="a"),
            rule(source="192.168.0.0/16", name="b"),
        ]
        findings = findings_for(rules)
        self.assertNotIn("FW-004", ids_on(findings, 1))

    def test_deny_rule_not_flagged_partial(self):
        rules = [
            rule(source="10.0.0.0/8", name="a"),
            rule(action="deny", source="10.0.0.0/7", log=True, name="b"),
        ]
        findings = findings_for(rules)
        self.assertNotIn("FW-004", ids_on(findings, 1))

    def test_earlier_deny_partially_shadows_later_allow(self):
        rules = [
            rule(action="deny", port="23", source="any", destination="any", protocol="tcp", log=True, name="block-telnet"),
            rule(port="20-1024", source="10.0.0.0/8", name="admin-range"),
        ]
        findings = findings_for(rules)
        self.assertIn("FW-004", ids_on(findings, 1))
        fw004 = [f for f in findings if f.rule_id == "FW-004"][0]
        self.assertEqual(fw004.evidence["overlaps_rule"], 0)
        self.assertEqual(fw004.evidence["overlaps_action"], "deny")

    def test_partial_evidence_fields(self):
        rules = [rule(port="80,443", name="web"), rule(port="20-1024", name="admin-range")]
        findings = findings_for(rules)
        fw004 = [f for f in findings if f.rule_id == "FW-004"][0]
        self.assertEqual(fw004.rule_index, 1)
        self.assertEqual(fw004.evidence["overlaps_rule"], 0)
        self.assertEqual(fw004.evidence["overlaps_name"], "web")

    def test_full_shadow_beats_partial(self):
        rules = [
            rule(source="10.0.0.0/8", port="443", name="first"),
            rule(source="10.0.0.0/8", port="80,443", name="second"),
            rule(source="10.1.0.0/16", port="443", name="third"),
        ]
        findings = findings_for(rules)
        self.assertIn("FW-003", ids_on(findings, 2))
        self.assertNotIn("FW-004", ids_on(findings, 2))

    def test_duplicate_beats_shadow_and_partial(self):
        rules = [
            rule(source="10.0.0.0/8", name="first"),
            rule(source="10.0.0.0/8", name="dup"),
        ]
        findings = findings_for(rules)
        found = ids_on(findings, 1)
        self.assertIn("FW-005", found)
        self.assertNotIn("FW-003", found)
        self.assertNotIn("FW-004", found)

    def test_catch_all_deny_not_flagged_partial(self):
        rules = [
            rule(source="10.0.0.0/8", name="internal"),
            rule(action="deny", source="any", destination="any", port="any", protocol="any", log=True, name="deny-all"),
        ]
        findings = findings_for(rules)
        self.assertNotIn("FW-004", ids_on(findings, 1))
        self.assertNotIn("FW-003", ids_on(findings, 1))

    def test_later_rule_never_shadows_earlier(self):
        rules = [
            rule(source="10.1.0.0/16", name="narrow"),
            rule(source="10.0.0.0/8", name="wide"),
        ]
        findings = findings_for(rules)
        self.assertEqual(ids_on(findings, 0), [])
        self.assertEqual(ids_on(findings, 1).count("FW-003"), 0)

    def test_partial_port_list_vs_range(self):
        rules = [
            rule(port="80,443", name="web"),
            rule(port="443,8443", name="alt"),
        ]
        findings = findings_for(rules)
        self.assertIn("FW-004", ids_on(findings, 1))


if __name__ == "__main__":
    unittest.main()
