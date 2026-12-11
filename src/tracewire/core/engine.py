"""Scan orchestration: walk files, run scanners, apply suppressions, collect stats."""

from __future__ import annotations

import logging
from collections.abc import Iterator, Mapping, Sequence
from dataclasses import dataclass, field
from pathlib import Path

from tracewire import __version__
from tracewire.core.finding import Finding, Severity
from tracewire.core.rules import RuleSet, load_rules
from tracewire.core.source import SourceFile
from tracewire.core.suppress import is_suppressed
from tracewire.core.walker import DEFAULT_MAX_FILE_SIZE, Walker, WalkStats
from tracewire.scanners import SCANNERS
from tracewire.scanners.base import Scanner, ScannerFactory

log = logging.getLogger(__name__)


@dataclass(frozen=True, slots=True)
class ScanConfig:
    root: Path
    respect_gitignore: bool = True
    max_file_size: int = DEFAULT_MAX_FILE_SIZE
    rules_dirs: tuple[Path, ...] = ()
    scanners: tuple[str, ...] | None = None  # None = all registered


@dataclass(slots=True)
class ScanStats:
    walk: WalkStats = field(default_factory=WalkStats)
    suppressed: int = 0
    errors: list[str] = field(default_factory=list)


@dataclass(slots=True)
class ScanResult:
    root: Path
    findings: list[Finding]
    stats: ScanStats
    rules: RuleSet
    version: str = __version__

    @property
    def security_findings(self) -> list[Finding]:
        return [f for f in self.findings if not f.is_inventory]

    @property
    def inventory(self) -> list[Finding]:
        return [f for f in self.findings if f.is_inventory]

    def count_by_severity(self) -> dict[Severity, int]:
        counts = dict.fromkeys(Severity, 0)
        for finding in self.findings:
            counts[finding.severity] += 1
        return counts

    def exceeds(self, threshold: Severity) -> bool:
        return any(f.severity.at_least(threshold) for f in self.security_findings)


class Engine:
    def __init__(
        self,
        config: ScanConfig,
        registry: Mapping[str, ScannerFactory] | None = None,
        rules: RuleSet | None = None,
    ) -> None:
        self.config = config
        self.registry = dict(registry if registry is not None else SCANNERS)
        self.rules = rules or load_rules(config.rules_dirs, known_scanners=self.registry)
        self.stats = ScanStats()
        self._scanners = self._build_scanners()

    def _build_scanners(self) -> list[Scanner]:
        names: Sequence[str] = self.config.scanners or tuple(self.registry)
        unknown = [n for n in names if n not in self.registry]
        if unknown:
            raise ValueError(f"unknown scanner(s): {', '.join(unknown)}")
        return [self.registry[n](self.rules.for_scanner(n)) for n in names]

    def _scan_file(self, source: SourceFile) -> Iterator[Finding]:
        for scanner in self._scanners:
            if not scanner.applies_to(source):
                continue
            try:
                for finding in scanner.scan(source):
                    if is_suppressed(source, finding.line, self.rules.get(finding.rule_id)):
                        self.stats.suppressed += 1
                        continue
                    yield finding
            except Exception as exc:  # one bad file must not abort a scan
                log.debug("scanner %s failed on %s", scanner.name, source.rel, exc_info=True)
                self.stats.errors.append(f"{scanner.name}: {source.rel}: {exc}")

    def iter_findings(self) -> Iterator[Finding]:
        """Stream findings file by file. File contents are released after each file."""
        walker = Walker(
            self.config.root,
            respect_gitignore=self.config.respect_gitignore,
            max_file_size=self.config.max_file_size,
        )
        self.stats.walk = walker.stats
        for walked in walker:
            yield from self._scan_file(SourceFile(walked.path, walked.rel, walked.size))

    def run(self) -> ScanResult:
        unique: dict[str, Finding] = {}
        for finding in self.iter_findings():
            unique.setdefault(finding.id, finding)
        findings = sorted(unique.values(), key=Finding.sort_key)
        return ScanResult(self.config.root, findings, self.stats, self.rules)


def scan(config: ScanConfig) -> ScanResult:
    return Engine(config).run()
