"""Tests for address, port and rule matching math."""

import unittest

from fwlint.engine import parse_address_set, parse_port_set, parse_rule
from fwlint.matching import (
    address_covers,
    address_overlaps,
    is_broad,
    is_public,
    port_contains,
    port_covers,
    port_overlaps,
    port_width,
    protocols_cover,
    protocols_overlap,
    rule_covers,
    rule_overlaps,
    same_match,
)


def addr(value):
    return parse_address_set(value, "field", "label")


def ports(value):
    return parse_port_set(value, "field", "label")


def fwrule(**kwargs):
    raw = {"action": "allow", "source": "10.0.0.0/8", "destination": "10.1.0.0/16", "port": "443", "protocol": "tcp", "log": True, "name": "r"}
    raw.update(kwargs)
    return parse_rule(raw, 0, "label")


class AddressCoversTests(unittest.TestCase):
    def test_any_covers_any(self):
        self.assertTrue(address_covers(addr("any"), addr("any")))

    def test_any_covers_specific(self):
        self.assertTrue(address_covers(addr("any"), addr("10.0.0.0/8")))

    def test_specific_does_not_cover_any(self):
        self.assertFalse(address_covers(addr("10.0.0.0/8"), addr("any")))

    def test_supernet_covers_subnet(self):
        self.assertTrue(address_covers(addr("10.0.0.0/8"), addr("10.1.2.0/24")))

    def test_subnet_does_not_cover_supernet(self):
        self.assertFalse(address_covers(addr("10.1.2.0/24"), addr("10.0.0.0/8")))

    def test_equal_covers(self):
        self.assertTrue(address_covers(addr("10.0.0.0/8"), addr("10.0.0.0/8")))

    def test_disjoint_does_not_cover(self):
        self.assertFalse(address_covers(addr("10.0.0.0/8"), addr("192.168.1.0/24")))

    def test_union_of_two_halves_covers_supernet(self):
        self.assertTrue(address_covers(addr("10.0.0.0/25,10.0.0.128/25"), addr("10.0.0.0/24")))

    def test_union_with_gap_does_not_cover(self):
        self.assertFalse(address_covers(addr("10.0.0.0/25,10.0.0.192/26"), addr("10.0.0.0/24")))

    def test_mixed_union_covers_both_families(self):
        self.assertTrue(address_covers(addr("10.0.0.0/8,2001:db8::/32"), addr("10.1.0.0/16,2001:db8:1::/48")))

    def test_ipv4_does_not_cover_ipv6(self):
        self.assertFalse(address_covers(addr("0.0.0.0/0"), addr("::/0")))

    def test_ipv6_supernet_covers_subnet(self):
        self.assertTrue(address_covers(addr("2001:db8::/32"), addr("2001:db8:abcd::/48")))

    def test_list_of_specific_networks_covers_one(self):
        self.assertTrue(address_covers(addr("10.0.0.0/8,192.168.0.0/16"), addr("192.168.5.0/24")))

    def test_list_does_not_cover_missing_network(self):
        self.assertFalse(address_covers(addr("10.0.0.0/8,192.168.0.0/16"), addr("172.16.0.0/12")))

    def test_two_quarters_and_other_half_cover(self):
        self.assertTrue(address_covers(addr("10.0.0.0/26,10.0.0.64/26,10.0.0.128/25"), addr("10.0.0.0/24")))


class AddressOverlapsTests(unittest.TestCase):
    def test_any_overlaps(self):
        self.assertTrue(address_overlaps(addr("any"), addr("10.0.0.0/8")))
        self.assertTrue(address_overlaps(addr("10.0.0.0/8"), addr("any")))

    def test_identical_overlaps(self):
        self.assertTrue(address_overlaps(addr("10.0.0.0/8"), addr("10.0.0.0/8")))

    def test_supernet_overlaps_subnet(self):
        self.assertTrue(address_overlaps(addr("10.0.0.0/8"), addr("10.9.9.0/24")))

    def test_disjoint_does_not_overlap(self):
        self.assertFalse(address_overlaps(addr("10.0.0.0/8"), addr("192.168.1.0/24")))

    def test_adjacent_networks_do_not_overlap(self):
        self.assertFalse(address_overlaps(addr("10.0.0.0/25"), addr("10.0.0.128/25")))

    def test_ipv4_and_ipv6_do_not_overlap(self):
        self.assertFalse(address_overlaps(addr("0.0.0.0/0"), addr("::/0")))

    def test_mixed_list_overlaps_one(self):
        self.assertTrue(address_overlaps(addr("10.0.0.0/8,2001:db8::/32"), addr("2001:db8:1::/48")))


class PortMathTests(unittest.TestCase):
    def test_width_single(self):
        self.assertEqual(port_width(ports("443")), 1)

    def test_width_range(self):
        self.assertEqual(port_width(ports("80-90")), 11)

    def test_width_merged(self):
        self.assertEqual(port_width(ports("80-90,85-100")), 21)

    def test_width_list(self):
        self.assertEqual(port_width(ports("22,80,443")), 3)

    def test_contains_point(self):
        self.assertTrue(port_contains(ports("80-90"), 85))
        self.assertTrue(port_contains(ports("80-90"), 80))
        self.assertTrue(port_contains(ports("80-90"), 90))

    def test_contains_point_edges(self):
        self.assertFalse(port_contains(ports("80-90"), 79))
        self.assertFalse(port_contains(ports("80-90"), 91))

    def test_contains_any(self):
        self.assertTrue(port_contains(ports("any"), 0))
        self.assertTrue(port_contains(ports("any"), 65535))

    def test_covers_equal(self):
        self.assertTrue(port_covers(ports("80-90"), ports("80-90")))

    def test_covers_superset_range(self):
        self.assertTrue(port_covers(ports("any"), ports("22")))
        self.assertTrue(port_covers(ports("1-1024"), ports("20-25")))

    def test_covers_union(self):
        self.assertTrue(port_covers(ports("80-90,91-100"), ports("80-100")))

    def test_union_with_gap_does_not_cover(self):
        self.assertFalse(port_covers(ports("80-89,91-100"), ports("80-100")))

    def test_narrow_does_not_cover_wide(self):
        self.assertFalse(port_covers(ports("443"), ports("any")))

    def test_list_covers_one(self):
        self.assertTrue(port_covers(ports("80,443,8080"), ports("443")))

    def test_overlap_true(self):
        self.assertTrue(port_overlaps(ports("80-90"), ports("85-95")))

    def test_overlap_boundary_point(self):
        self.assertTrue(port_overlaps(ports("80-90"), ports("90-100")))

    def test_adjacent_does_not_overlap(self):
        self.assertFalse(port_overlaps(ports("80-90"), ports("91-100")))

    def test_list_overlap(self):
        self.assertTrue(port_overlaps(ports("80,443"), ports("443,8080")))

    def test_list_disjoint(self):
        self.assertFalse(port_overlaps(ports("80,443"), ports("22,3389")))

    def test_any_overlaps_everything(self):
        self.assertTrue(port_overlaps(ports("any"), ports("22")))
        self.assertTrue(port_overlaps(ports("22"), ports("any")))


class ProtocolMathTests(unittest.TestCase):
    def test_cover_tcp(self):
        self.assertTrue(protocols_cover(frozenset({"tcp"}), frozenset({"tcp"})))

    def test_any_covers_tcp(self):
        self.assertTrue(protocols_cover(frozenset({"tcp", "udp"}), frozenset({"tcp"})))

    def test_tcp_does_not_cover_any(self):
        self.assertFalse(protocols_cover(frozenset({"tcp"}), frozenset({"tcp", "udp"})))

    def test_udp_does_not_cover_tcp(self):
        self.assertFalse(protocols_cover(frozenset({"udp"}), frozenset({"tcp"})))

    def test_overlap(self):
        self.assertTrue(protocols_overlap(frozenset({"tcp"}), frozenset({"tcp", "udp"})))

    def test_no_overlap(self):
        self.assertFalse(protocols_overlap(frozenset({"tcp"}), frozenset({"udp"})))


class RuleRelationTests(unittest.TestCase):
    def test_identical_rules_same_match(self):
        self.assertTrue(same_match(fwrule(), fwrule()))

    def test_same_match_ignores_action(self):
        self.assertTrue(same_match(fwrule(action="allow"), fwrule(action="deny")))

    def test_same_match_ignores_log(self):
        self.assertTrue(same_match(fwrule(log=True), fwrule(log=False)))

    def test_same_match_ignores_name(self):
        self.assertTrue(same_match(fwrule(name="a"), fwrule(name="b")))

    def test_different_source_not_same_match(self):
        self.assertFalse(same_match(fwrule(source="10.0.0.0/8"), fwrule(source="10.0.0.0/9")))

    def test_different_port_not_same_match(self):
        self.assertFalse(same_match(fwrule(port="443"), fwrule(port="444")))

    def test_different_protocol_not_same_match(self):
        self.assertFalse(same_match(fwrule(protocol="tcp"), fwrule(protocol="udp")))

    def test_different_destination_not_same_match(self):
        self.assertFalse(same_match(fwrule(destination="10.1.0.0/16"), fwrule(destination="10.2.0.0/16")))

    def test_equivalent_port_order_same_match(self):
        self.assertTrue(same_match(fwrule(port="80,443"), fwrule(port="443,80")))

    def test_rule_covers_equal(self):
        self.assertTrue(rule_covers(fwrule(), fwrule()))

    def test_rule_covers_broader(self):
        broad = fwrule(source="any", destination="any", port="any", protocol="any")
        narrow = fwrule(source="10.0.0.0/8", destination="10.1.0.0/16", port="443", protocol="tcp")
        self.assertTrue(rule_covers(broad, narrow))

    def test_rule_narrow_does_not_cover_broad(self):
        broad = fwrule(source="any", destination="any", port="any", protocol="any")
        narrow = fwrule(source="10.0.0.0/8", destination="10.1.0.0/16", port="443", protocol="tcp")
        self.assertFalse(rule_covers(narrow, broad))

    def test_rule_source_must_cover(self):
        self.assertFalse(rule_covers(fwrule(source="10.0.0.0/9"), fwrule(source="10.0.0.0/8")))

    def test_rule_destination_must_cover(self):
        self.assertFalse(rule_covers(fwrule(destination="10.1.0.0/17"), fwrule(destination="10.1.0.0/16")))

    def test_rule_port_must_cover(self):
        self.assertFalse(rule_covers(fwrule(port="443"), fwrule(port="80,443")))

    def test_rule_protocol_must_cover(self):
        self.assertFalse(rule_covers(fwrule(protocol="tcp"), fwrule(protocol="any")))

    def test_rule_overlap_true(self):
        self.assertTrue(rule_overlaps(fwrule(source="10.0.0.0/8"), fwrule(source="10.1.0.0/16")))

    def test_rule_overlap_false_on_source(self):
        self.assertFalse(rule_overlaps(fwrule(source="10.0.0.0/8"), fwrule(source="192.168.0.0/16")))

    def test_rule_overlap_false_on_destination(self):
        self.assertFalse(rule_overlaps(fwrule(destination="10.1.0.0/16"), fwrule(destination="10.2.0.0/16")))

    def test_rule_overlap_false_on_port(self):
        self.assertFalse(rule_overlaps(fwrule(port="443"), fwrule(port="80")))

    def test_rule_overlap_false_on_protocol(self):
        self.assertFalse(rule_overlaps(fwrule(protocol="tcp"), fwrule(protocol="udp")))

    def test_rule_overlap_any_protocol(self):
        self.assertTrue(rule_overlaps(fwrule(protocol="any"), fwrule(protocol="udp")))


class BroadAndPublicTests(unittest.TestCase):
    def test_any_is_broad(self):
        self.assertTrue(is_broad(addr("any")))

    def test_v4_slash8_is_broad(self):
        self.assertTrue(is_broad(addr("10.0.0.0/8")))

    def test_v4_slash7_is_broad(self):
        self.assertTrue(is_broad(addr("10.0.0.0/7")))

    def test_v4_slash9_is_not_broad(self):
        self.assertFalse(is_broad(addr("10.0.0.0/9")))

    def test_v4_slash24_is_not_broad(self):
        self.assertFalse(is_broad(addr("10.0.1.0/24")))

    def test_v6_slash16_is_broad(self):
        self.assertTrue(is_broad(addr("2001:db8::/16")))

    def test_v6_slash17_is_not_broad(self):
        self.assertFalse(is_broad(addr("2001:db8::/17")))

    def test_mixed_list_with_one_broad_is_broad(self):
        self.assertTrue(is_broad(addr("10.0.0.0/8,192.168.1.0/24")))

    def test_mixed_list_without_broad_is_not_broad(self):
        self.assertFalse(is_broad(addr("10.0.0.0/9,192.168.1.0/24")))

    def test_any_is_public(self):
        self.assertTrue(is_public(addr("any")))

    def test_rfc1918_ranges_are_private(self):
        for value in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16"):
            with self.subTest(value=value):
                self.assertFalse(is_public(addr(value)))

    def test_loopback_and_link_local_are_private(self):
        for value in ("127.0.0.0/8", "169.254.0.0/16", "127.0.0.1/32"):
            with self.subTest(value=value):
                self.assertFalse(is_public(addr(value)))

    def test_public_ipv4_is_public(self):
        for value in ("8.8.8.0/24", "198.51.100.0/24", "172.32.0.0/12", "203.0.113.5/32"):
            with self.subTest(value=value):
                self.assertTrue(is_public(addr(value)))

    def test_ipv6_private_ranges(self):
        for value in ("fc00::/7", "fd12::/16", "fe80::/10", "::1/128"):
            with self.subTest(value=value):
                self.assertFalse(is_public(addr(value)))

    def test_ipv6_global_is_public(self):
        self.assertTrue(is_public(addr("2001:db8::/32")))

    def test_mixed_private_and_public_is_public(self):
        self.assertTrue(is_public(addr("10.0.0.0/8,8.8.8.0/24")))

    def test_mixed_private_only_is_not_public(self):
        self.assertFalse(is_public(addr("10.0.0.0/8,192.168.0.0/16")))


if __name__ == "__main__":
    unittest.main()
