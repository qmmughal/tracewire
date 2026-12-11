"""Scanner protocol, registry, and the shared Finding factory."""

from __future__ import annotations

from collections.abc import Callable, Iterator, Mapping, Sequence
from typing import Protocol

from tracewire.core.finding import Finding, Severity, make_finding_id
from tracewire.core.redact import safe_snippet
from tracewire.core.rules import Rule
from tracewire.core.source import SourceFile


class Scanner(Protocol):
    """A scanner is constructed once per scan with its rules, then fed files."""

    name: str

    def applies_to(self, source: SourceFile) -> bool: ...

    def scan(self, source: SourceFile) -> Iterator[Finding]: ...


ScannerFactory = Callable[[Sequence[Rule]], Scanner]


def make_finding(
    rule: Rule,
    source: SourceFile,
    line: int,
    snippet: str,
    *,
    column: int | None = None,
    confidence: float | None = None,
    severity: Severity | None = None,
    description: str | None = None,
    properties: Mapping[str, str] | None = None,
) -> Finding:
    """Create a Finding from a rule. ``snippet`` must already be secret-redacted."""
    clean = safe_snippet(snippet)
    return Finding(
        id=make_finding_id(rule.id, source.rel, line, clean),
        rule_id=rule.id,
        scanner=rule.scanner,
        severity=severity or rule.severity,
        confidence=max(0.0, min(1.0, rule.confidence if confidence is None else confidence)),
        file=source.rel,
        line=max(1, line),
        column=column,
        snippet=clean,
        description=description or rule.description,
        remediation=rule.remediation,
        properties=dict(properties or {}),
    )
