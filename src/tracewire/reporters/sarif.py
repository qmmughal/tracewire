"""SARIF 2.1.0 reporter compatible with GitHub Code Scanning."""

from __future__ import annotations

import json
from typing import Any

from tracewire.core.engine import ScanResult
from tracewire.core.finding import Finding, Severity
from tracewire.core.rules import Rule

SARIF_SCHEMA = (
    "https://raw.githubusercontent.com/oasis-tcs/sarif-spec/master/Schemata/sarif-schema-2.1.0.json"
)
TOOL_URI = "https://github.com/qmmughal/ai-tracewire"

_LEVEL: dict[Severity, str] = {
    Severity.CRITICAL: "error",
    Severity.HIGH: "error",
    Severity.MEDIUM: "warning",
    Severity.LOW: "note",
    Severity.INFO: "note",
}


def _driver_rule(rule: Rule) -> dict[str, Any]:
    return {
        "id": rule.id,
        "name": rule.name,
        "shortDescription": {"text": rule.name},
        "fullDescription": {"text": rule.description},
        "help": {
            "text": f"{rule.remediation}\n\nFalse-positive risk: {rule.false_positive_risk}. "
            f"{rule.false_positive_notes}".strip()
        },
        "defaultConfiguration": {"level": _LEVEL[rule.severity]},
        "properties": {
            "scanner": rule.scanner,
            "severity": rule.severity.value,
            "confidence": rule.confidence,
            "false_positive_risk": rule.false_positive_risk,
            "tags": ["security", "ai", rule.scanner],
        },
    }


def _sarif_result(finding: Finding) -> dict[str, Any]:
    region: dict[str, Any] = {
        "startLine": finding.line,
        "snippet": {"text": finding.snippet},
    }
    if finding.column is not None:
        region["startColumn"] = finding.column

    entry: dict[str, Any] = {
        "ruleId": finding.rule_id,
        "level": _LEVEL[finding.severity],
        "message": {"text": finding.description},
        "locations": [
            {
                "physicalLocation": {
                    "artifactLocation": {
                        "uri": finding.file,
                        "uriBaseId": "%SRCROOT%",
                    },
                    "region": region,
                }
            }
        ],
        "partialFingerprints": {"primaryLocationLineHash": finding.id},
        "properties": {
            "severity": finding.severity.value,
            "confidence": round(finding.confidence, 3),
            "scanner": finding.scanner,
            "remediation": finding.remediation,
            **dict(finding.properties),
        },
    }
    if finding.is_inventory:
        entry["kind"] = "informational"
    return entry


class SarifReporter:
    name = "sarif"

    def render(self, result: ScanResult) -> str:
        referenced_ids = {f.rule_id for f in result.findings}
        rules_out = [_driver_rule(rule) for rule in result.rules if rule.id in referenced_ids]
        payload: dict[str, Any] = {
            "$schema": SARIF_SCHEMA,
            "version": "2.1.0",
            "runs": [
                {
                    "tool": {
                        "driver": {
                            "name": "tracewire",
                            "version": result.version,
                            "informationUri": TOOL_URI,
                            "rules": rules_out,
                        }
                    },
                    "originalUriBaseIds": {
                        "%SRCROOT%": {"uri": result.root.resolve().as_uri().rstrip("/") + "/"}
                    },
                    "results": [_sarif_result(f) for f in result.findings],
                }
            ],
        }
        return json.dumps(payload, indent=2, ensure_ascii=False) + "\n"
