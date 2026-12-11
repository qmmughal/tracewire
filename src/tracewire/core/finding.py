"""The single Finding model shared by all scanners and reporters."""

from __future__ import annotations

import hashlib
from collections.abc import Mapping
from dataclasses import dataclass, field
from enum import StrEnum
from typing import Any


class Severity(StrEnum):
    """Ordered severity levels. INFO is used for inventory (non-security) findings."""

    INFO = "info"
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"

    @property
    def rank(self) -> int:
        return _RANK[self]

    def at_least(self, other: Severity) -> bool:
        return self.rank >= other.rank

    @classmethod
    def parse(cls, value: str) -> Severity:
        try:
            return cls(value.strip().lower())
        except ValueError as exc:
            allowed = ", ".join(s.value for s in cls)
            raise ValueError(f"invalid severity {value!r}; expected one of: {allowed}") from exc


_RANK: dict[Severity, int] = {s: i for i, s in enumerate(Severity)}


def make_finding_id(rule_id: str, file: str, line: int, snippet: str) -> str:
    """Stable fingerprint: identical issue at the same place yields the same id across runs."""
    normalized = " ".join(snippet.split())
    digest = hashlib.sha256(f"{rule_id}|{file}|{line}|{normalized}".encode()).hexdigest()
    return digest[:16]


@dataclass(frozen=True, slots=True)
class Finding:
    """One result produced by a scanner.

    Inventory items (AI-BOM entries) are Findings with ``severity=INFO`` and their
    provider/model/kind stored in ``properties``.
    """

    id: str
    rule_id: str
    scanner: str
    severity: Severity
    confidence: float
    file: str
    line: int
    snippet: str
    description: str
    remediation: str
    column: int | None = None
    properties: Mapping[str, str] = field(default_factory=dict)

    def __post_init__(self) -> None:
        if not 0.0 <= self.confidence <= 1.0:
            raise ValueError(f"confidence must be within [0, 1], got {self.confidence}")
        if self.line < 1:
            raise ValueError(f"line must be >= 1, got {self.line}")

    @property
    def is_inventory(self) -> bool:
        return self.severity is Severity.INFO

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "rule_id": self.rule_id,
            "scanner": self.scanner,
            "severity": self.severity.value,
            "confidence": round(self.confidence, 3),
            "file": self.file,
            "line": self.line,
            "column": self.column,
            "snippet": self.snippet,
            "description": self.description,
            "remediation": self.remediation,
            "properties": dict(self.properties),
        }

    def sort_key(self) -> tuple[str, int, str, str]:
        return (self.file, self.line, self.rule_id, self.id)
