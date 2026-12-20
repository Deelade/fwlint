# fwlint

[![CI](https://github.com/Deelade/fwlint/actions/workflows/ci.yml/badge.svg)](https://github.com/Deelade/fwlint/actions/workflows/ci.yml)

Static security auditor for JSON firewall rule sets. fwlint parses a ruleset, normalizes every source, destination, port and protocol with the Python standard library, and flags risky, shadowed, duplicate or over-broad rules with 15 rules mapped to stable IDs and severities. It reports findings as text, JSON or SARIF 2.1.0 for code scanning. Written in Python 3.10+ with zero external dependencies.

## Why

Firewall rule sets grow one exception at a time. A `permit any any` rule, a shadowed deny, a telnet hole or a database port open to a `/8` can sit unnoticed for years because the rule that makes them unreachable is three lines above. fwlint is a fast, offline check you can run in a terminal or a CI job before a ruleset change reaches the firewall.

## How it works

1. **Parse** each ruleset file (`name`, `default_policy`, `rules`; each rule has `action`, `source`, `destination`, `port`, `protocol`, `log` and an optional `name`). Addresses accept `any`, a CIDR or IP, a comma-separated list or a JSON list; host bits are normalized with `ipaddress`. Ports accept `any`, a single port, `low-high` ranges or a comma list; ranges are validated, sorted and merged. Protocol is `tcp`, `udp` or `any`.
2. **Model** the rule space as source x destination x port x protocol. Address and port coverage is exact: a union of networks or ranges can cover a wider one, and IPv4 and IPv6 never overlap.
3. **Evaluate** every rule in order. Rules are checked for duplicate, full shadowing and partial shadowing (first match wins), then for the remaining FW rules.
4. **Report** findings sorted by severity (critical, high, medium, low), then file, rule index and rule ID.

## Requirements

Python 3.10 or newer. No third-party packages.

## Usage

Run from the repository root:

```
python -m fwlint scan PATH [--format text|json|sarif] [--fail-on critical|high|medium|low] [-o FILE]
python -m fwlint rules
python -m fwlint --version
```

`PATH` can be a single `.json` ruleset file or a directory (searched recursively for `*.json`, sorted by path).

### Example: scan the bundled rulesets

```
$ python -m fwlint scan examples
fwlint 1.0.0: scanned 4 files, 29 findings (critical 1, high 14, medium 9, low 5)

[CRITICAL] FW-001 Allow any to any on all ports - examples/any-any.json rule 0 (permit-all)
  Allows every protocol from any source to any destination on all ports.
  Evidence: action=allow; source=any; destination=any; port=any; protocol=any
  Fix: Delete the rule or scope source, destination, port and protocol to the traffic the service actually needs.

[HIGH] FW-002 Default policy is allow - examples/any-any.json ruleset
  Default policy is allow, so traffic that matches none of the 1 rule(s) is permitted.
  Evidence: default_policy=allow; rule_count=1
  Fix: Set default_policy to 'deny' and add explicit allow rules for needed traffic.
...
```

That run exits with code `1` because findings at or above the default `--fail-on high` threshold exist.

A ruleset with ordering problems shows the shadowing rules in action:

```
$ python -m fwlint scan examples/shadowed.json
fwlint 1.0.0: scanned 1 file, 8 findings (critical 0, high 4, medium 2, low 2)

[HIGH] FW-003 Shadowed rule (never reached) - examples/shadowed.json rule 2 (allow-web-tls)
  Can never match: earlier rule 0 (allow-web, allow) covers all of its source, destination, port and protocol space.
  Evidence: shadowed_by=0; shadowed_by_name=allow-web; shadowed_by_action=allow
  Fix: Remove the shadowed rule or reorder the rules so the intended rule is reached first.
...

[MEDIUM] FW-005 Duplicate rule - examples/shadowed.json rule 1 (allow-web-again)
  Repeats rule 0 (allow-web) with the same action and match criteria.
  Evidence: duplicate_of=0; duplicate_name=allow-web; action=allow
  Fix: Delete the duplicate rule.
```

### Bundled examples

| File | What it contains | Findings |
| --- | --- | --- |
| `examples/clean.json` | Scoped internal allows, a logged telnet deny and a logged deny-all | 0 |
| `examples/any-any.json` | `allow any any` on all ports with default policy `allow` | 9 (1 critical, 4 high, 3 medium, 1 low) |
| `examples/shadowed.json` | Duplicate rule, rules shadowed by earlier rules, a broad admin range | 8 (0 critical, 4 high, 2 medium, 2 low) |
| `examples/sensitive-ports.json` | SSH from any, public telnet, public SMB, broad database ports, 1-65535 to any | 12 (0 critical, 6 high, 4 medium, 2 low) |

### Other formats

```
$ python -m fwlint scan examples --format json
{
  "tool": "fwlint",
  "version": "1.0.0",
  "files_scanned": 4,
  "summary": {
    "total": 29,
    "critical": 1,
    "high": 14,
    "medium": 9,
    "low": 5
  },
  "findings": [...]
}
```

`--format sarif` emits a SARIF 2.1.0 log with rule metadata (title, description, help text, `security-severity`, tags and default level) and one result per finding with file, line 1 and evidence properties. For `examples/any-any.json` it contains 15 rules and 9 results, and for all four examples it contains 15 rules and 29 results. Use `-o report.sarif` to write to a file instead of stdout.

### Exit codes

| Code | Meaning |
| --- | --- |
| `0` | Scan completed, no finding at or above `--fail-on` (default `high`) |
| `1` | Scan completed and at least one finding is at or above `--fail-on` |
| `2` | Usage, I/O or parse error (missing path, invalid JSON, missing field, bad address, port or protocol) |

## Rules

| ID | Severity | Detects |
| --- | --- | --- |
| FW-001 | critical | `allow` rule with `any` source, `any` destination, `any` port and `any` protocol |
| FW-002 | high | Ruleset `default_policy` is `allow` |
| FW-003 | high | Shadowed rule: an earlier rule covers its full source, destination, port and protocol space (first match wins, usually the same action) |
| FW-004 | medium | Partially shadowed `allow` rule: an earlier rule overlaps part of its traffic |
| FW-005 | medium | Duplicate rule: same action, source, destination, port and protocol as an earlier rule |
| FW-006 | high | `allow` to a sensitive port (22, 23, 1433, 3306, 3389, 5432, 6379, 27017) from `any` or a broad network |
| FW-007 | high | `allow` of TCP port 23 (Telnet) |
| FW-008 | high | `allow` of TCP port 445 (SMB) from `any` or a non-private public network |
| FW-009 | low | `allow` rule with `log` false |
| FW-010 | medium | `allow` rule covering more than 1000 ports (or `any`) with `any` as source or destination |
| FW-011 | low | `default_policy` is `deny` but no explicit deny-all rule exists, so blocked traffic is not logged |
| FW-012 | low | Rule has no `name` |
| FW-013 | low | `deny` rule with `log` false |
| FW-014 | medium | `allow` rule with `any` source |
| FW-015 | medium | `allow` rule with `any` destination |

Every finding carries the rule ID, severity, file, rule index (`-1` for ruleset-level findings), rule name, plain detail, evidence and a concrete fix. A rule can raise several findings (for example a `permit all` rule hits FW-001, FW-006, FW-007, FW-008, FW-009, FW-010, FW-014 and FW-015).

### Detection details

- **Ordering findings**: for each rule the first earlier rule with the same action and match criteria is a duplicate (FW-005). Otherwise an earlier rule that fully covers the later rule makes it unreachable (FW-003, reported once, citing the earliest full cover). Otherwise an earlier overlapping rule produces FW-004 for later `allow` rules only; catch-all deny rules are not flagged.
- **Broad source**: `any` or a network with prefix `/8` or wider for IPv4, `/16` or wider for IPv6.
- **Public source**: `any` or at least one network that is not RFC 1918, loopback, link-local, IPv6 unique-local (`fc00::/7`), IPv6 link-local (`fe80::/10`) or `::1/128`.
- **Missing `log`** defaults to `false`. `any` combined with other addresses or ports is rejected as a parse error.

## Project layout

```
fwlint/
  __init__.py    version
  __main__.py    python -m fwlint entry point
  models.py      Rule, AddressSet, PortSet, FirewallRule, Ruleset, Finding, ScanResult, FirewallError
  matching.py    address/port coverage and overlap, rule relations, broad/public classification
  rules.py       rule catalog and ruleset evaluation
  engine.py      parsing, normalization, file loading and directory scan
  formats.py     text, JSON and SARIF 2.1.0 renderers
  cli.py         argparse CLI and exit codes
tests/           unittest suite (348 tests)
examples/        four sample rulesets
```

## Tests

```
python -m unittest discover -s tests -v
```

The suite has 348 tests and covers address and port normalization (IPv4 and IPv6, unions, merging, invalid input), exact coverage and overlap math, every FW rule with positive and negative cases, duplicate/shadow/partial-shadow precedence, parsing errors, file and directory scanning, all three output formats, SARIF rule metadata and result mapping, and CLI exit codes and thresholds. CI runs the same tests and demo commands on Python 3.10, 3.11 and 3.12.

## Limitations

- Static heuristics on the JSON ruleset schema above only. It does not parse iptables, nftables, pfSense, Cisco ACLs or cloud security group exports directly; convert them to this schema first.
- No stateful inspection, NAT, zone, interface, user or application-layer modeling. Rules are compared only on action, source, destination, port and protocol.
- Shadowing is pairwise: two earlier rules that together cover a later rule are not merged into one shadower.
- The 1000-port threshold in FW-010 and the broad-source prefix limits in FW-006 are fixed policy choices, not configurable.
- `log` defaults to `false` when omitted, and unknown JSON fields are ignored.
- Host bits in a CIDR are normalized silently (`10.0.0.99/24` becomes `10.0.0.0/24`) instead of rejected.

## License

MIT. See [LICENSE](LICENSE).
