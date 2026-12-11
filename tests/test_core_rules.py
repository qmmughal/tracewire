from __future__ import annotations

from pathlib import Path

import pytest

from tracewire.core.finding import Severity
from tracewire.core.rules import RuleError, load_rules, parse_rules_document

GOOD = """
rules:
  - id: TW-TST-001
    scanner: demo
    name: Demo rule
    severity: high
    confidence: 0.8
    false_positive_risk: low
    files: ["CLAUDE.md", "*.cursorrules"]
    targets: [comment, string]
    patterns: ['(?i)ignore previous']
    description: d
    remediation: r
    data: {foo: bar}
"""


def test_parse_valid_rule() -> None:
    [rule] = parse_rules_document(GOOD, "mem", known_scanners=["demo"])
    assert rule.severity is Severity.HIGH
    assert rule.matches_file("docs/CLAUDE.md")
    assert rule.matches_file("x.cursorrules")
    assert not rule.matches_file("README.md")
    assert rule.targets_kind("comment") and not rule.targets_kind("docstring")
    assert [m.group(0) for m in rule.search("pls IGNORE PREVIOUS stuff")] == ["IGNORE PREVIOUS"]
    assert rule.data["foo"] == "bar"


def test_rule_without_files_matches_everything() -> None:
    doc = GOOD.replace('    files: ["CLAUDE.md", "*.cursorrules"]\n', "")
    [rule] = parse_rules_document(doc, "mem")
    assert rule.matches_file("any/where.txt")


@pytest.mark.parametrize(
    ("old", "new", "message"),
    [
        ("severity: high", "severity: urgent", "invalid severity"),
        ("confidence: 0.8", "confidence: 1.8", "within"),
        ("confidence: 0.8", "confidence: yes", "must be a number"),
        ("'(?i)ignore previous'", "'(unclosed'", "invalid regex"),
        ("id: TW-TST-001", "id: nope", "'id' must look like"),
        ("targets: [comment, string]", "targets: [weird]", "unknown target"),
        ("false_positive_risk: low", "false_positive_risk: tiny", "false_positive_risk"),
        ("    remediation: r\n", "", "missing required"),
    ],
)
def test_invalid_rules_fail_fast(old: str, new: str, message: str) -> None:
    with pytest.raises(RuleError, match=message):
        parse_rules_document(GOOD.replace(old, new), "mem", known_scanners=["demo"])


def test_unknown_scanner_rejected() -> None:
    with pytest.raises(RuleError, match="unknown scanner"):
        parse_rules_document(GOOD, "mem", known_scanners=["other"])


def test_invalid_yaml_and_shape() -> None:
    with pytest.raises(RuleError, match="invalid YAML"):
        parse_rules_document("rules: [", "mem")
    with pytest.raises(RuleError, match="top-level"):
        parse_rules_document("rules: 3", "mem")
    assert parse_rules_document("", "mem") == []


def test_load_rules_from_dir_and_duplicates(tmp_path: Path) -> None:
    (tmp_path / "a.yaml").write_text(GOOD, encoding="utf-8")
    rules = load_rules([tmp_path], include_builtin=False)
    assert len(rules) == 1 and rules.get("TW-TST-001").name == "Demo rule"
    (tmp_path / "b.yml").write_text(GOOD, encoding="utf-8")
    with pytest.raises(RuleError, match="duplicate rule id"):
        load_rules([tmp_path], include_builtin=False)


def test_missing_rules_dir(tmp_path: Path) -> None:
    with pytest.raises(RuleError, match="not found"):
        load_rules([tmp_path / "nope"], include_builtin=False)
