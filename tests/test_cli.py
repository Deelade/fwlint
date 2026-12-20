"""End-to-end tests for the command line interface."""

import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
EXAMPLES = ROOT / "examples"
ALL_RULE_IDS = [f"FW-{number:03d}" for number in range(1, 16)]


def run_cli(*args):
    env = dict(os.environ)
    env["PYTHONPATH"] = str(ROOT) + os.pathsep + env.get("PYTHONPATH", "")
    return subprocess.run(
        [sys.executable, "-m", "fwlint", *args],
        cwd=ROOT,
        env=env,
        capture_output=True,
        text=True,
    )


def write_json(directory, name, doc):
    path = Path(directory) / name
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(doc), encoding="utf-8")
    return path


class VersionAndHelpTests(unittest.TestCase):
    def test_version_flag(self):
        proc = run_cli("--version")
        self.assertEqual(proc.returncode, 0)
        self.assertEqual(proc.stdout.strip(), "fwlint 1.0.0")

    def test_no_arguments_is_usage_error(self):
        proc = run_cli()
        self.assertEqual(proc.returncode, 2)
        self.assertIn("usage:", proc.stderr)

    def test_unknown_subcommand_exits_two(self):
        proc = run_cli("frobnicate")
        self.assertEqual(proc.returncode, 2)

    def test_help_lists_commands(self):
        proc = run_cli("--help")
        self.assertEqual(proc.returncode, 0)
        self.assertIn("scan", proc.stdout)
        self.assertIn("rules", proc.stdout)


class ScanExitCodeTests(unittest.TestCase):
    def test_examples_default_text_exit_one(self):
        proc = run_cli("scan", "examples")
        self.assertEqual(proc.returncode, 1)
        self.assertIn("fwlint 1.0.0: scanned 4 files, 29 findings", proc.stdout)
        self.assertIn("[CRITICAL] FW-001 Allow any to any on all ports", proc.stdout)

    def test_clean_ruleset_exits_zero(self):
        proc = run_cli("scan", "examples/clean.json")
        self.assertEqual(proc.returncode, 0)
        self.assertIn("scanned 1 file, 0 findings", proc.stdout)
        self.assertIn("No findings.", proc.stdout)

    def test_clean_with_fail_on_low_exits_zero(self):
        proc = run_cli("scan", "examples/clean.json", "--fail-on", "low")
        self.assertEqual(proc.returncode, 0)

    def test_any_any_file(self):
        proc = run_cli("scan", "examples/any-any.json")
        self.assertEqual(proc.returncode, 1)
        self.assertIn("scanned 1 file, 9 findings (critical 1, high 4, medium 3, low 1)", proc.stdout)

    def test_shadowed_file(self):
        proc = run_cli("scan", "examples/shadowed.json")
        self.assertEqual(proc.returncode, 1)
        self.assertIn("scanned 1 file, 8 findings (critical 0, high 4, medium 2, low 2)", proc.stdout)

    def test_sensitive_ports_file(self):
        proc = run_cli("scan", "examples/sensitive-ports.json")
        self.assertEqual(proc.returncode, 1)
        self.assertIn("scanned 1 file, 12 findings (critical 0, high 6, medium 4, low 2)", proc.stdout)

    def test_fail_on_critical_passes_high_only_file(self):
        proc = run_cli("scan", "examples/shadowed.json", "--fail-on", "critical")
        self.assertEqual(proc.returncode, 0)
        self.assertIn("8 findings", proc.stdout)

    def test_fail_on_critical_fails_any_any(self):
        proc = run_cli("scan", "examples/any-any.json", "--fail-on", "critical")
        self.assertEqual(proc.returncode, 1)

    def test_fail_on_medium_fails(self):
        proc = run_cli("scan", "examples/shadowed.json", "--fail-on", "medium")
        self.assertEqual(proc.returncode, 1)

    def test_fail_on_low_fails_clean_with_low_only(self):
        with tempfile.TemporaryDirectory() as tmp:
            doc = {
                "name": "low-only",
                "default_policy": "deny",
                "rules": [
                    {"name": "deny-all", "action": "deny", "source": "any", "destination": "any", "port": "any", "protocol": "any", "log": False}
                ],
            }
            path = write_json(tmp, "low.json", doc)
            proc = run_cli("scan", str(path), "--fail-on", "low")
        self.assertEqual(proc.returncode, 1)
        self.assertIn("FW-013", proc.stdout)


class ThresholdTests(unittest.TestCase):
    def medium_only(self, directory):
        doc = {
            "name": "medium-only",
            "default_policy": "deny",
            "rules": [
                {"name": "egress", "action": "allow", "source": "10.0.0.0/8", "destination": "any", "port": "443", "protocol": "tcp", "log": True},
                {"name": "deny-all", "action": "deny", "source": "any", "destination": "any", "port": "any", "protocol": "any", "log": True},
            ],
        }
        return write_json(directory, "medium.json", doc)

    def test_default_fail_on_high_passes(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = self.medium_only(tmp)
            proc = run_cli("scan", str(path))
        self.assertEqual(proc.returncode, 0)
        self.assertIn("FW-015", proc.stdout)

    def test_fail_on_medium_fails(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = self.medium_only(tmp)
            proc = run_cli("scan", str(path), "--fail-on", "medium")
        self.assertEqual(proc.returncode, 1)

    def test_fail_on_low_fails(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = self.medium_only(tmp)
            proc = run_cli("scan", str(path), "--fail-on", "low")
        self.assertEqual(proc.returncode, 1)


class ReportOutputTests(unittest.TestCase):
    def test_json_format_stdout(self):
        proc = run_cli("scan", "examples", "--format", "json")
        self.assertEqual(proc.returncode, 1)
        report = json.loads(proc.stdout)
        self.assertEqual(report["tool"], "fwlint")
        self.assertEqual(report["files_scanned"], 4)
        self.assertEqual(report["summary"]["total"], 29)
        self.assertEqual(len(report["findings"]), 29)

    def test_json_format_clean(self):
        proc = run_cli("scan", "examples/clean.json", "--format", "json")
        self.assertEqual(proc.returncode, 0)
        report = json.loads(proc.stdout)
        self.assertEqual(report["summary"], {"total": 0, "critical": 0, "high": 0, "medium": 0, "low": 0})
        self.assertEqual(report["findings"], [])

    def test_sarif_format_stdout(self):
        proc = run_cli("scan", "examples/any-any.json", "--format", "sarif")
        self.assertEqual(proc.returncode, 1)
        log = json.loads(proc.stdout)
        self.assertEqual(log["version"], "2.1.0")
        self.assertEqual(len(log["runs"][0]["tool"]["driver"]["rules"]), 15)
        self.assertEqual(len(log["runs"][0]["results"]), 9)

    def test_sarif_to_file(self):
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp) / "report.sarif"
            proc = run_cli("scan", "examples", "--format", "sarif", "-o", str(out))
            self.assertEqual(proc.returncode, 1)
            self.assertEqual(proc.stdout, "")
            log = json.loads(out.read_text(encoding="utf-8"))
        self.assertEqual(log["version"], "2.1.0")
        self.assertEqual(len(log["runs"][0]["results"]), 29)

    def test_output_to_missing_directory_exits_two(self):
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp) / "nope" / "report.txt"
            proc = run_cli("scan", "examples/clean.json", "-o", str(out))
        self.assertEqual(proc.returncode, 2)
        self.assertIn("cannot write", proc.stderr)
        self.assertEqual(proc.stdout, "")

    def test_unknown_format_is_usage_error(self):
        proc = run_cli("scan", "examples", "--format", "xml")
        self.assertEqual(proc.returncode, 2)


class ErrorHandlingTests(unittest.TestCase):
    def test_missing_path_exits_two(self):
        proc = run_cli("scan", "examples/does-not-exist.json")
        self.assertEqual(proc.returncode, 2)
        self.assertIn("fwlint: error:", proc.stderr)
        self.assertIn("no such file or directory", proc.stderr)
        self.assertEqual(proc.stdout, "")

    def test_invalid_json_exits_two(self):
        with tempfile.TemporaryDirectory() as tmp:
            bad = Path(tmp) / "bad.json"
            bad.write_text("{ not json", encoding="utf-8")
            proc = run_cli("scan", str(bad))
        self.assertEqual(proc.returncode, 2)
        self.assertIn("invalid JSON", proc.stderr)
        self.assertEqual(proc.stdout, "")

    def test_empty_directory_exits_two(self):
        with tempfile.TemporaryDirectory() as tmp:
            proc = run_cli("scan", tmp)
        self.assertEqual(proc.returncode, 2)
        self.assertIn("no .json ruleset files found", proc.stderr)

    def test_ruleset_without_rules_exits_two(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = write_json(tmp, "p.json", {"name": "x", "default_policy": "deny"})
            proc = run_cli("scan", str(path))
        self.assertEqual(proc.returncode, 2)
        self.assertIn("'rules' must be a list of rule objects", proc.stderr)

    def test_ruleset_without_default_policy_exits_two(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = write_json(tmp, "p.json", {"name": "x", "rules": []})
            proc = run_cli("scan", str(path))
        self.assertEqual(proc.returncode, 2)
        self.assertIn("default_policy must be 'allow' or 'deny'", proc.stderr)

    def test_invalid_rule_exits_two(self):
        with tempfile.TemporaryDirectory() as tmp:
            doc = {
                "name": "bad",
                "default_policy": "deny",
                "rules": [
                    {"name": "ok", "action": "allow", "source": "10.0.0.0/8", "destination": "10.1.0.0/16", "port": "443", "protocol": "tcp"},
                    {"name": "bad", "action": "allow", "source": "not-an-ip", "destination": "any", "port": "443", "protocol": "tcp"},
                ],
            }
            path = write_json(tmp, "bad.json", doc)
            proc = run_cli("scan", str(path))
        self.assertEqual(proc.returncode, 2)
        self.assertIn("rule 1", proc.stderr)
        self.assertIn("invalid source address or CIDR", proc.stderr)
        self.assertEqual(proc.stdout, "")

    def test_invalid_protocol_exits_two(self):
        with tempfile.TemporaryDirectory() as tmp:
            doc = {
                "name": "bad",
                "default_policy": "deny",
                "rules": [
                    {"name": "bad", "action": "allow", "source": "any", "destination": "any", "port": "443", "protocol": "icmp"}
                ],
            }
            path = write_json(tmp, "bad.json", doc)
            proc = run_cli("scan", str(path))
        self.assertEqual(proc.returncode, 2)
        self.assertIn("protocol must be", proc.stderr)


class RulesCommandTests(unittest.TestCase):
    def test_rules_command_lists_all_rules(self):
        proc = run_cli("rules")
        self.assertEqual(proc.returncode, 0)
        for rule_id in ALL_RULE_IDS:
            self.assertEqual(proc.stdout.count(rule_id), 1, rule_id)
        self.assertIn("Allow any to any on all ports", proc.stdout)
        self.assertEqual(proc.stdout.count("Fix:"), 15)

    def test_rules_command_contains_every_title(self):
        proc = run_cli("rules")
        for title in ("Default policy is allow", "Shadowed rule (never reached)", "Telnet allowed", "SMB allowed from any or public source", "Duplicate rule"):
            self.assertIn(title, proc.stdout)


if __name__ == "__main__":
    unittest.main()
