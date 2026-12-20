"""Tests for ruleset, rule, address, port and protocol parsing."""

import json
import tempfile
import unittest
from pathlib import Path

from fwlint.engine import (
    format_address_set,
    format_ports,
    format_protocols,
    load_ruleset_file,
    parse_address_set,
    parse_port_set,
    parse_protocols,
    parse_rule,
    parse_ruleset,
    scan_path,
)
from fwlint.models import ALL_PROTOCOLS, FirewallError


class AddressParsingTests(unittest.TestCase):
    def test_any(self):
        parsed = parse_address_set("any", "source", "label")
        self.assertTrue(parsed.any)
        self.assertEqual(parsed.networks, ())

    def test_any_case_insensitive_and_spaces(self):
        parsed = parse_address_set("  ANY ", "source", "label")
        self.assertTrue(parsed.any)

    def test_single_cidr(self):
        parsed = parse_address_set("10.0.0.0/8", "source", "label")
        self.assertFalse(parsed.any)
        self.assertEqual([str(net) for net in parsed.networks], ["10.0.0.0/8"])

    def test_single_host_becomes_32(self):
        parsed = parse_address_set("10.1.2.3", "source", "label")
        self.assertEqual([str(net) for net in parsed.networks], ["10.1.2.3/32"])

    def test_host_bits_are_normalized(self):
        parsed = parse_address_set("10.0.0.99/24", "source", "label")
        self.assertEqual([str(net) for net in parsed.networks], ["10.0.0.0/24"])

    def test_comma_list(self):
        parsed = parse_address_set("10.0.0.0/8, 192.168.1.0/24", "source", "label")
        self.assertEqual([str(net) for net in parsed.networks], ["10.0.0.0/8", "192.168.1.0/24"])

    def test_json_list(self):
        parsed = parse_address_set(["192.168.1.0/24", "10.0.0.0/8"], "source", "label")
        self.assertEqual([str(net) for net in parsed.networks], ["10.0.0.0/8", "192.168.1.0/24"])

    def test_duplicates_are_removed(self):
        parsed = parse_address_set("10.0.0.0/8,10.0.0.0/8,10.1.0.0/16", "source", "label")
        self.assertEqual(len(parsed.networks), 2)

    def test_ipv6_supported(self):
        parsed = parse_address_set("2001:db8::/32", "source", "label")
        self.assertEqual([str(net) for net in parsed.networks], ["2001:db8::/32"])

    def test_mixed_family_sorted_v4_first(self):
        parsed = parse_address_set("2001:db8::/32,10.0.0.0/8", "source", "label")
        self.assertEqual([str(net) for net in parsed.networks], ["10.0.0.0/8", "2001:db8::/32"])

    def test_invalid_values_raise(self):
        for value in ("not-an-ip", "300.1.1.1/24", "10.0.0.0/33", "10.0.0.0/8,", ",10.0.0.0/8", "", [123], ["10.0.0.0/8", 5], 42, None, {"a": 1}):
            with self.subTest(value=value):
                with self.assertRaises(FirewallError):
                    parse_address_set(value, "source", "label")

    def test_any_combined_with_other_raises(self):
        for value in ("any,10.0.0.0/8", ["any", "10.0.0.0/8"], "ANY, 192.168.0.0/16"):
            with self.subTest(value=value):
                with self.assertRaises(FirewallError) as ctx:
                    parse_address_set(value, "source", "label")
                self.assertIn("cannot combine 'any'", str(ctx.exception))

    def test_error_names_label_and_field(self):
        with self.assertRaises(FirewallError) as ctx:
            parse_address_set("bad", "destination", "x.json: rule 2")
        message = str(ctx.exception)
        self.assertIn("x.json: rule 2", message)
        self.assertIn("destination", message)

    def test_format_any(self):
        parsed = parse_address_set("any", "source", "label")
        self.assertEqual(format_address_set(parsed), "any")

    def test_format_list(self):
        parsed = parse_address_set("10.0.0.0/8,192.168.1.0/24", "source", "label")
        self.assertEqual(format_address_set(parsed), "10.0.0.0/8,192.168.1.0/24")


class PortParsingTests(unittest.TestCase):
    def test_any(self):
        parsed = parse_port_set("any", "port", "label")
        self.assertTrue(parsed.any)
        self.assertEqual(parsed.intervals, ())

    def test_any_upper(self):
        self.assertTrue(parse_port_set("Any", "port", "label").any)

    def test_single_port_string(self):
        parsed = parse_port_set("443", "port", "label")
        self.assertEqual(parsed.intervals, ((443, 443),))

    def test_single_port_int(self):
        parsed = parse_port_set(443, "port", "label")
        self.assertEqual(parsed.intervals, ((443, 443),))

    def test_range(self):
        self.assertEqual(parse_port_set("80-90", "port", "label").intervals, ((80, 90),))

    def test_range_with_spaces(self):
        self.assertEqual(parse_port_set("80 - 90", "port", "label").intervals, ((80, 90),))

    def test_comma_list_sorted(self):
        self.assertEqual(parse_port_set("443,80,8080", "port", "label").intervals, ((80, 80), (443, 443), (8080, 8080)))

    def test_adjacent_ports_merge(self):
        self.assertEqual(parse_port_set("80,81,82", "port", "label").intervals, ((80, 82),))

    def test_overlapping_ranges_merge(self):
        self.assertEqual(parse_port_set("80-90,85-100,101", "port", "label").intervals, ((80, 101),))

    def test_json_list_of_ints(self):
        self.assertEqual(parse_port_set([443, 80], "port", "label").intervals, ((80, 80), (443, 443)))

    def test_json_list_mixed(self):
        self.assertEqual(parse_port_set(["443", 80], "port", "label").intervals, ((80, 80), (443, 443)))

    def test_boundary_zero(self):
        self.assertEqual(parse_port_set("0", "port", "label").intervals, ((0, 0),))

    def test_boundary_65535(self):
        self.assertEqual(parse_port_set("65535", "port", "label").intervals, ((65535, 65535),))

    def test_full_range(self):
        self.assertEqual(parse_port_set("0-65535", "port", "label").intervals, ((0, 65535),))

    def test_display_single(self):
        self.assertEqual(format_ports(parse_port_set("443", "port", "label")), "443")

    def test_display_range(self):
        self.assertEqual(format_ports(parse_port_set("80-90", "port", "label")), "80-90")

    def test_display_merged(self):
        self.assertEqual(format_ports(parse_port_set("80-90,85-100,443", "port", "label")), "80-100,443")

    def test_display_any(self):
        self.assertEqual(format_ports(parse_port_set("any", "port", "label")), "any")

    def test_invalid_values_raise(self):
        for value in ("abc", "80-", "-1", "65536", "90-80", "1-2-3", "any,80", ["any", 80], "", [], None, 1.5, True):
            with self.subTest(value=value):
                with self.assertRaises(FirewallError):
                    parse_port_set(value, "port", "label")

    def test_error_names_label(self):
        with self.assertRaises(FirewallError) as ctx:
            parse_port_set("99999", "port", "y.json: rule 1")
        message = str(ctx.exception)
        self.assertIn("y.json: rule 1", message)
        self.assertIn("outside 0-65535", message)


class ProtocolParsingTests(unittest.TestCase):
    def test_tcp(self):
        self.assertEqual(parse_protocols("tcp", "label"), frozenset({"tcp"}))

    def test_udp(self):
        self.assertEqual(parse_protocols("udp", "label"), frozenset({"udp"}))

    def test_any(self):
        self.assertEqual(parse_protocols("any", "label"), ALL_PROTOCOLS)

    def test_case_and_space(self):
        self.assertEqual(parse_protocols(" TCP ", "label"), frozenset({"tcp"}))

    def test_invalid_values_raise(self):
        for value in ("icmp", "tcp,udp", "", "tcpp", 6, None, ["tcp"]):
            with self.subTest(value=value):
                with self.assertRaises(FirewallError):
                    parse_protocols(value, "label")

    def test_format_protocols(self):
        self.assertEqual(format_protocols(frozenset({"tcp"})), "tcp")
        self.assertEqual(format_protocols(ALL_PROTOCOLS), "any")


class RuleParsingTests(unittest.TestCase):
    def test_minimal_rule_defaults(self):
        raw = {"action": "allow", "source": "any", "destination": "any", "port": "any", "protocol": "any"}
        parsed = parse_rule(raw, 0, "label")
        self.assertEqual(parsed.index, 0)
        self.assertEqual(parsed.name, "rule-0")
        self.assertFalse(parsed.has_name)
        self.assertFalse(parsed.log)
        self.assertEqual(parsed.action, "allow")
        self.assertEqual(parsed.protocols, ALL_PROTOCOLS)

    def test_full_rule(self):
        raw = {"name": " web ", "action": "DENY", "source": "10.0.0.0/8", "destination": "10.1.0.0/16", "port": "80-90", "protocol": "TCP", "log": True}
        parsed = parse_rule(raw, 3, "label")
        self.assertEqual(parsed.index, 3)
        self.assertEqual(parsed.name, "web")
        self.assertTrue(parsed.has_name)
        self.assertEqual(parsed.action, "deny")
        self.assertTrue(parsed.log)
        self.assertEqual(parsed.ports.intervals, ((80, 90),))

    def test_empty_name_means_unnamed(self):
        raw = {"name": "   ", "action": "allow", "source": "any", "destination": "any", "port": "80", "protocol": "tcp"}
        parsed = parse_rule(raw, 2, "label")
        self.assertFalse(parsed.has_name)
        self.assertEqual(parsed.name, "rule-2")

    def test_rule_not_object_raises(self):
        with self.assertRaises(FirewallError) as ctx:
            parse_rule(["not", "an", "object"], 1, "label")
        self.assertIn("rule 1", str(ctx.exception))

    def test_missing_fields_raise(self):
        base = {"action": "allow", "source": "any", "destination": "any", "port": "any", "protocol": "any"}
        for field in ("source", "destination", "port", "protocol"):
            raw = dict(base)
            del raw[field]
            with self.subTest(field=field):
                with self.assertRaises(FirewallError) as ctx:
                    parse_rule(raw, 0, "label")
                self.assertIn(f"missing required field '{field}'", str(ctx.exception))

    def test_bad_action_raises(self):
        for value in ("permit", "", None, 1, "allow deny"):
            raw = {"action": value, "source": "any", "destination": "any", "port": "any", "protocol": "any"}
            with self.subTest(value=value):
                with self.assertRaises(FirewallError) as ctx:
                    parse_rule(raw, 0, "label")
                self.assertIn("action must be 'allow' or 'deny'", str(ctx.exception))

    def test_bad_log_type_raises(self):
        for value in ("true", 1, 0, None, []):
            raw = {"action": "allow", "source": "any", "destination": "any", "port": "any", "protocol": "any", "log": value}
            with self.subTest(value=value):
                with self.assertRaises(FirewallError) as ctx:
                    parse_rule(raw, 0, "label")
                self.assertIn("log must be true or false", str(ctx.exception))

    def test_bad_name_type_raises(self):
        for value in (5, [], {"x": 1}):
            raw = {"name": value, "action": "allow", "source": "any", "destination": "any", "port": "any", "protocol": "any"}
            with self.subTest(value=value):
                with self.assertRaises(FirewallError) as ctx:
                    parse_rule(raw, 0, "label")
                self.assertIn("name must be a string", str(ctx.exception))

    def test_unknown_fields_ignored(self):
        raw = {"action": "allow", "source": "any", "destination": "any", "port": "80", "protocol": "tcp", "comment": "ignored", "priority": 5}
        parsed = parse_rule(raw, 0, "label")
        self.assertEqual(parsed.action, "allow")


class RulesetParsingTests(unittest.TestCase):
    def valid(self):
        return {
            "name": "edge",
            "default_policy": "deny",
            "rules": [{"name": "web", "action": "allow", "source": "10.0.0.0/8", "destination": "10.1.0.0/16", "port": "443", "protocol": "tcp", "log": True}],
        }

    def test_valid_ruleset(self):
        parsed = parse_ruleset(self.valid(), "x.json")
        self.assertEqual(parsed.name, "edge")
        self.assertEqual(parsed.default_policy, "deny")
        self.assertEqual(len(parsed.rules), 1)
        self.assertEqual(parsed.rules[0].name, "web")

    def test_default_policy_case_insensitive(self):
        doc = self.valid()
        doc["default_policy"] = " ALLOW "
        self.assertEqual(parse_ruleset(doc).default_policy, "allow")

    def test_missing_name_defaults_unnamed(self):
        doc = self.valid()
        del doc["name"]
        self.assertEqual(parse_ruleset(doc).name, "unnamed")

    def test_blank_name_defaults_unnamed(self):
        doc = self.valid()
        doc["name"] = "   "
        self.assertEqual(parse_ruleset(doc).name, "unnamed")

    def test_empty_rules_allowed(self):
        doc = {"name": "empty", "default_policy": "deny", "rules": []}
        parsed = parse_ruleset(doc)
        self.assertEqual(parsed.rules, ())

    def test_not_object_raises(self):
        for value in ([], "text", 5, None):
            with self.subTest(value=value):
                with self.assertRaises(FirewallError) as ctx:
                    parse_ruleset(value, "f.json")
                self.assertIn("must be a JSON object", str(ctx.exception))

    def test_bad_name_raises(self):
        doc = self.valid()
        doc["name"] = 5
        with self.assertRaises(FirewallError) as ctx:
            parse_ruleset(doc)
        self.assertIn("'name' must be a string", str(ctx.exception))

    def test_missing_default_policy_raises(self):
        doc = self.valid()
        del doc["default_policy"]
        with self.assertRaises(FirewallError) as ctx:
            parse_ruleset(doc)
        self.assertIn("default_policy must be 'allow' or 'deny'", str(ctx.exception))

    def test_bad_default_policy_raises(self):
        for value in ("drop", "", None, 1):
            doc = self.valid()
            doc["default_policy"] = value
            with self.subTest(value=value):
                with self.assertRaises(FirewallError):
                    parse_ruleset(doc)

    def test_missing_rules_raises(self):
        doc = self.valid()
        del doc["rules"]
        with self.assertRaises(FirewallError) as ctx:
            parse_ruleset(doc)
        self.assertIn("'rules' must be a list of rule objects", str(ctx.exception))

    def test_rules_not_list_raises(self):
        for value in ({}, "x", 3, None):
            doc = self.valid()
            doc["rules"] = value
            with self.subTest(value=value):
                with self.assertRaises(FirewallError):
                    parse_ruleset(doc)

    def test_bad_rule_reports_index(self):
        doc = self.valid()
        doc["rules"].append({"action": "allow", "source": "any", "destination": "any", "port": "bad", "protocol": "tcp"})
        with self.assertRaises(FirewallError) as ctx:
            parse_ruleset(doc, "z.json")
        self.assertIn("z.json: rule 1", str(ctx.exception))


class FileLoadingTests(unittest.TestCase):
    def test_load_valid_file(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "rules.json"
            path.write_text(json.dumps({"name": "n", "default_policy": "deny", "rules": []}), encoding="utf-8")
            parsed = load_ruleset_file(path)
        self.assertEqual(parsed.name, "n")

    def test_missing_file_raises(self):
        with self.assertRaises(FirewallError) as ctx:
            load_ruleset_file(Path("/nonexistent/nope.json"))
        self.assertIn("cannot read file", str(ctx.exception))

    def test_invalid_json_raises_with_position(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "bad.json"
            path.write_text("{ not json", encoding="utf-8")
            with self.assertRaises(FirewallError) as ctx:
                load_ruleset_file(path)
        message = str(ctx.exception)
        self.assertIn("invalid JSON", message)
        self.assertIn("line 1", message)

    def test_invalid_utf8_raises(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "bin.json"
            path.write_bytes(b"\xff\xfe\x00")
            with self.assertRaises(FirewallError) as ctx:
                load_ruleset_file(path)
        self.assertIn("not valid UTF-8", str(ctx.exception))


class ScanPathTests(unittest.TestCase):
    def write(self, directory, name, doc):
        path = Path(directory) / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(json.dumps(doc), encoding="utf-8")
        return path

    def test_single_file(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = self.write(tmp, "a.json", {"name": "a", "default_policy": "allow", "rules": []})
            result = scan_path(path)
        self.assertEqual(result.files_scanned, 1)
        self.assertEqual([f.rule_id for f in result.findings], ["FW-002"])

    def test_directory_recursive_sorted(self):
        doc = {"name": "a", "default_policy": "allow", "rules": []}
        with tempfile.TemporaryDirectory() as tmp:
            self.write(tmp, "b.json", doc)
            self.write(tmp, "sub/a.json", doc)
            (Path(tmp) / "notes.txt").write_text("ignore me", encoding="utf-8")
            result = scan_path(tmp)
        self.assertEqual(result.files_scanned, 2)
        self.assertEqual(result.findings[0].file, (Path(tmp) / "b.json").as_posix())
        self.assertEqual(result.findings[1].file, (Path(tmp) / "sub" / "a.json").as_posix())

    def test_empty_directory_raises(self):
        with tempfile.TemporaryDirectory() as tmp:
            with self.assertRaises(FirewallError) as ctx:
                scan_path(tmp)
        self.assertIn("no .json ruleset files found", str(ctx.exception))

    def test_missing_path_raises(self):
        with self.assertRaises(FirewallError) as ctx:
            scan_path("/does/not/exist.json")
        self.assertIn("no such file or directory", str(ctx.exception))

    def test_findings_sorted_by_severity(self):
        doc = {
            "name": "mixed",
            "default_policy": "deny",
            "rules": [
                {"name": "open", "action": "allow", "source": "any", "destination": "any", "port": "any", "protocol": "any", "log": True}
            ],
        }
        with tempfile.TemporaryDirectory() as tmp:
            path = self.write(tmp, "m.json", doc)
            result = scan_path(path)
        ids = [f.rule_id for f in result.findings]
        self.assertEqual(ids[0], "FW-001")
        self.assertEqual(ids[-1], "FW-011")
        ranks = [{"critical": 4, "high": 3, "medium": 2, "low": 1}[f.severity] for f in result.findings]
        self.assertEqual(ranks, sorted(ranks, reverse=True))


if __name__ == "__main__":
    unittest.main()
