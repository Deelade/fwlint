"""Tests for the text, JSON and SARIF 2.1.0 report renderers."""

import json
import unittest
from pathlib import Path

from fwlint import __version__
from fwlint.engine import scan_path
from fwlint.formats import (
    build_report,
    build_sarif,
    format_json,
    format_rules_text,
    format_sarif,
    format_text,
    render,
)
from fwlint.models import ScanResult
from fwlint.rules import RULES

ROOT = Path(__file__).resolve().parent.parent
EXAMPLES = ROOT / "examples"
ALL_IDS = [f"FW-{number:03d}" for number in range(1, 16)]
LEVEL = {"critical": "error", "high": "error", "medium": "warning", "low": "note"}


class FormatTextTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.result = scan_path("examples")
        cls.clean = scan_path("examples/clean.json")

    def test_summary_line(self):
        text = format_text(self.result)
        self.assertIn("fwlint 1.0.0: scanned 4 files, 29 findings (critical 1, high 14, medium 9, low 5)", text)

    def test_clean_summary_line_and_message(self):
        text = format_text(self.clean)
        self.assertIn("fwlint 1.0.0: scanned 1 file, 0 findings (critical 0, high 0, medium 0, low 0)", text)
        self.assertIn("No findings.", text)

    def test_clean_has_no_finding_blocks(self):
        text = format_text(self.clean)
        self.assertNotIn("[", text)
        self.assertNotIn("Evidence:", text)

    def test_ends_with_newline(self):
        self.assertTrue(format_text(self.result).endswith("\n"))

    def test_critical_block(self):
        text = format_text(self.result)
        self.assertIn("[CRITICAL] FW-001 Allow any to any on all ports - examples/any-any.json rule 0 (permit-all)", text)
        self.assertIn("Allows every protocol from any source to any destination on all ports.", text)
        self.assertIn("Evidence: action=allow; source=any; destination=any; port=any; protocol=any", text)
        self.assertIn("Fix: Delete the rule", text)

    def test_ruleset_location(self):
        text = format_text(self.result)
        self.assertIn("[HIGH] FW-002 Default policy is allow - examples/any-any.json ruleset", text)

    def test_evidence_formats_lists_and_bools(self):
        text = format_text(self.result)
        self.assertIn("Evidence: matched_ports=[22, 23, 1433, 3306, 3389, 5432, 6379, 27017]; source_broad=true", text)
        self.assertIn("Evidence: default_policy=allow; rule_count=1", text)

    def test_all_severity_tags_present(self):
        text = format_text(self.result)
        for tag in ("[CRITICAL]", "[HIGH]", "[MEDIUM]", "[LOW]"):
            self.assertIn(tag, text)

    def test_finding_count_blocks(self):
        text = format_text(self.result)
        self.assertEqual(text.count("\n["), 29)

    def test_each_rule_id_appears(self):
        text = format_text(self.result)
        for rule_id in ("FW-001", "FW-002", "FW-003", "FW-004", "FW-005", "FW-006", "FW-007", "FW-008", "FW-009", "FW-010", "FW-011", "FW-014", "FW-015"):
            self.assertIn(rule_id, text)


class FormatJsonTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.result = scan_path("examples")
        cls.clean = scan_path("examples/clean.json")
        cls.report = build_report(cls.result)

    def test_top_level_keys(self):
        self.assertEqual(sorted(self.report), ["files_scanned", "findings", "summary", "tool", "version"])

    def test_tool_and_version(self):
        self.assertEqual(self.report["tool"], "fwlint")
        self.assertEqual(self.report["version"], __version__)

    def test_files_scanned(self):
        self.assertEqual(self.report["files_scanned"], 4)

    def test_summary(self):
        self.assertEqual(self.report["summary"], {"total": 29, "critical": 1, "high": 14, "medium": 9, "low": 5})

    def test_findings_length(self):
        self.assertEqual(len(self.report["findings"]), 29)

    def test_first_finding(self):
        first = self.report["findings"][0]
        self.assertEqual(first["rule_id"], "FW-001")
        self.assertEqual(first["severity"], "critical")

    def test_finding_dict_keys(self):
        first = self.report["findings"][0]
        for key in ("rule_id", "severity", "file", "rule_index", "rule_name", "title", "detail", "remediation", "evidence"):
            self.assertIn(key, first)

    def test_ruleset_finding_in_json(self):
        fw002 = [f for f in self.report["findings"] if f["rule_id"] == "FW-002"][0]
        self.assertEqual(fw002["rule_index"], -1)
        self.assertEqual(fw002["rule_name"], "default policy")

    def test_json_string_round_trip(self):
        parsed = json.loads(format_json(self.result))
        self.assertEqual(parsed, self.report)

    def test_json_ends_with_newline(self):
        self.assertTrue(format_json(self.result).endswith("\n"))

    def test_clean_json(self):
        report = build_report(self.clean)
        self.assertEqual(report["summary"], {"total": 0, "critical": 0, "high": 0, "medium": 0, "low": 0})
        self.assertEqual(report["findings"], [])


class FormatSarifTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.result = scan_path("examples")
        cls.log = build_sarif(cls.result)
        cls.sarif_run = cls.log["runs"][0]

    def test_version_and_schema(self):
        self.assertEqual(self.log["version"], "2.1.0")
        self.assertEqual(self.log["$schema"], "https://json.schemastore.org/sarif-2.1.0.json")

    def test_one_run(self):
        self.assertEqual(len(self.log["runs"]), 1)

    def test_driver_metadata(self):
        driver = self.sarif_run["tool"]["driver"]
        self.assertEqual(driver["name"], "fwlint")
        self.assertEqual(driver["version"], __version__)
        self.assertEqual(driver["informationUri"], "https://github.com/Deelade/fwlint")

    def test_rules_count(self):
        self.assertEqual(len(self.sarif_run["tool"]["driver"]["rules"]), 15)

    def test_rules_ids_in_order(self):
        self.assertEqual([r["id"] for r in self.sarif_run["tool"]["driver"]["rules"]], ALL_IDS)

    def test_rule_metadata_fields(self):
        for sarif_rule, rule in zip(self.sarif_run["tool"]["driver"]["rules"], RULES):
            with self.subTest(rule=rule.id):
                self.assertEqual(sarif_rule["name"], rule.id)
                self.assertEqual(sarif_rule["shortDescription"]["text"], rule.title)
                self.assertEqual(sarif_rule["fullDescription"]["text"], rule.description)
                self.assertIn(rule.remediation, sarif_rule["help"]["text"])
                self.assertEqual(sarif_rule["defaultConfiguration"]["level"], LEVEL[rule.severity])
                props = sarif_rule["properties"]
                self.assertEqual(props["severity"], rule.severity)
                self.assertEqual(props["security-severity"], rule.security_severity)
                self.assertEqual(props["tags"], list(rule.tags))

    def test_results_count(self):
        self.assertEqual(len(self.sarif_run["results"]), 29)

    def test_each_result_maps_to_rule(self):
        rule_ids = [r["id"] for r in self.sarif_run["tool"]["driver"]["rules"]]
        for item in self.sarif_run["results"]:
            with self.subTest(rule=item["ruleId"]):
                self.assertIn(item["ruleId"], rule_ids)
                self.assertEqual(rule_ids[item["ruleIndex"]], item["ruleId"])

    def test_each_result_level_matches_severity(self):
        for item, finding in zip(self.sarif_run["results"], self.result.findings):
            with self.subTest(rule=finding.rule_id):
                self.assertEqual(item["level"], LEVEL[finding.severity])
                self.assertEqual(item["properties"]["severity"], finding.severity)

    def test_result_message_and_location(self):
        first = self.sarif_run["results"][0]
        self.assertEqual(first["ruleId"], "FW-001")
        self.assertIn("Allow any to any on all ports", first["message"]["text"])
        location = first["locations"][0]["physicalLocation"]
        self.assertEqual(location["artifactLocation"]["uri"], "examples/any-any.json")
        self.assertEqual(location["region"]["startLine"], 1)

    def test_result_properties(self):
        first = self.sarif_run["results"][0]
        props = first["properties"]
        self.assertEqual(props["severity"], "critical")
        self.assertEqual(props["rule_index"], 0)
        self.assertEqual(props["rule_name"], "permit-all")
        self.assertEqual(props["evidence"]["port"], "any")

    def test_ruleset_level_property_is_minus_one(self):
        item = [r for r in self.sarif_run["results"] if r["ruleId"] == "FW-002"][0]
        self.assertEqual(item["properties"]["rule_index"], -1)
        self.assertEqual(item["properties"]["rule_name"], "default policy")

    def test_sarif_string_round_trip(self):
        parsed = json.loads(format_sarif(self.result))
        self.assertEqual(parsed, self.log)

    def test_sarif_ends_with_newline(self):
        self.assertTrue(format_sarif(self.result).endswith("\n"))

    def test_clean_sarif_has_no_results(self):
        log = build_sarif(scan_path("examples/clean.json"))
        self.assertEqual(log["runs"][0]["results"], [])
        self.assertEqual(len(log["runs"][0]["tool"]["driver"]["rules"]), 15)


class RenderAndRulesTextTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.result = scan_path("examples")

    def test_render_text(self):
        self.assertEqual(render(self.result, "text"), format_text(self.result))

    def test_render_json(self):
        self.assertEqual(render(self.result, "json"), format_json(self.result))

    def test_render_sarif(self):
        self.assertEqual(render(self.result, "sarif"), format_sarif(self.result))

    def test_render_unknown_raises(self):
        with self.assertRaises(ValueError):
            render(self.result, "xml")

    def test_rules_text_lists_every_id_once(self):
        text = format_rules_text()
        for rule_id in ALL_IDS:
            self.assertEqual(text.count(rule_id), 1, rule_id)

    def test_rules_text_has_fifteen_fixes(self):
        self.assertEqual(format_rules_text().count("Fix:"), 15)

    def test_rules_text_contains_titles_and_descriptions(self):
        text = format_rules_text()
        for rule in RULES:
            with self.subTest(rule=rule.id):
                self.assertIn(rule.title, text)
                self.assertIn(rule.description, text)
                self.assertIn(rule.remediation, text)

    def test_rules_text_ends_with_newline(self):
        self.assertTrue(format_rules_text().endswith("\n"))

    def test_empty_scan_result_summary(self):
        result = ScanResult(files_scanned=0, findings=())
        self.assertEqual(result.summary(), {"total": 0, "critical": 0, "high": 0, "medium": 0, "low": 0})
        self.assertIn("No findings.", format_text(result))


if __name__ == "__main__":
    unittest.main()
