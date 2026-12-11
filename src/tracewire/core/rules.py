"""YAML rule loading and validation.

Rules are data: contributors add detections by editing ``rules/*.yaml``. Each rule is
validated at load time and a malformed rule fails fast with file and field context.
"""

from __future__ import annotations

import re
from collections.abc import Iterable, Iterator, Mapping, Sequence
from dataclasses import dataclass, field
from importlib import resources
from pathlib import Path
from typing import Any

import pathspec
import yaml

from tracewire.core.finding import Severity

FP_RISKS = frozenset({"low", "medium", "high"})
TARGETS = frozenset({"any", "comment", "docstring", "string", "markdown"})
RULE_ID_RE = re.compile(r"^TW-[A-Z]{3}-\d{3}$|^[A-Z][A-Z0-9]*(-[A-Z0-9]+)+$")
REQUIRED = ("id", "scanner", "name", "severity", "confidence", "description", "remediation")


class RuleError(ValueError):
    """Raised when a rule file is malformed."""


@dataclass(frozen=True, slots=True)
class Rule:
    id: str
    scanner: str
    name: str
    severity: Severity
    confidence: float
    description: str
    remediation: str
    false_positive_risk: str = "medium"
    false_positive_notes: str = ""
    files: tuple[str, ...] = ()
    targets: tuple[str, ...] = ("any",)
    patterns: tuple[re.Pattern[str], ...] = ()
    allow_inline_suppression: bool = True
    data: Mapping[str, Any] = field(default_factory=dict)
    source: str = ""
    _file_spec: pathspec.GitIgnoreSpec | None = None

    def matches_file(self, rel_path: str) -> bool:
        """True if the rule applies to ``rel_path`` (no ``files`` means every file)."""
        return self._file_spec is None or self._file_spec.match_file(rel_path)

    def targets_kind(self, kind: str) -> bool:
        return "any" in self.targets or kind in self.targets

    def search(self, text: str) -> Iterator[re.Match[str]]:
        for pattern in self.patterns:
            yield from pattern.finditer(text)


@dataclass(frozen=True, slots=True)
class RuleSet:
    rules: tuple[Rule, ...]

    def for_scanner(self, scanner: str) -> tuple[Rule, ...]:
        return tuple(r for r in self.rules if r.scanner == scanner)

    def get(self, rule_id: str) -> Rule:
        for rule in self.rules:
            if rule.id == rule_id:
                return rule
        raise KeyError(rule_id)

    def __len__(self) -> int:
        return len(self.rules)

    def __iter__(self) -> Iterator[Rule]:
        return iter(self.rules)


def _fail(source: str, rule_id: str, message: str) -> RuleError:
    return RuleError(f"{source}: rule {rule_id or '<unknown>'}: {message}")


def _str_tuple(value: Any, source: str, rule_id: str, key: str) -> tuple[str, ...]:
    if value is None:
        return ()
    if isinstance(value, str):
        return (value,)
    if isinstance(value, list) and all(isinstance(v, str) for v in value):
        return tuple(value)
    raise _fail(source, rule_id, f"'{key}' must be a string or list of strings")


def _compile(patterns: Sequence[str], source: str, rule_id: str) -> tuple[re.Pattern[str], ...]:
    compiled: list[re.Pattern[str]] = []
    for pat in patterns:
        try:
            compiled.append(re.compile(pat))
        except re.error as exc:
            raise _fail(source, rule_id, f"invalid regex {pat!r}: {exc}") from exc
    return tuple(compiled)


def _confidence(raw: Any, source: str, rule_id: str) -> float:
    if isinstance(raw, bool) or not isinstance(raw, int | float):
        raise _fail(source, rule_id, "'confidence' must be a number")
    value = float(raw)
    if not 0.0 <= value <= 1.0:
        raise _fail(source, rule_id, "'confidence' must be within [0, 1]")
    return value


def _check_required(raw: Mapping[str, Any], source: str) -> str:
    rule_id = str(raw.get("id", ""))
    missing = [k for k in REQUIRED if k not in raw]
    if missing:
        raise _fail(source, rule_id, f"missing required field(s): {', '.join(missing)}")
    if not RULE_ID_RE.match(rule_id):
        raise _fail(source, rule_id, "'id' must look like TW-ABC-001")
    return rule_id


def parse_rule(raw: Any, source: str, known_scanners: Iterable[str] | None = None) -> Rule:
    if not isinstance(raw, Mapping):
        raise RuleError(f"{source}: each rule must be a mapping")
    rule_id = _check_required(raw, source)
    scanner = str(raw["scanner"])
    if known_scanners is not None and scanner not in set(known_scanners):
        raise _fail(source, rule_id, f"unknown scanner {scanner!r}")
    try:
        severity = Severity.parse(str(raw["severity"]))
    except ValueError as exc:
        raise _fail(source, rule_id, str(exc)) from exc
    fp_risk = str(raw.get("false_positive_risk", "medium"))
    if fp_risk not in FP_RISKS:
        raise _fail(source, rule_id, f"'false_positive_risk' must be one of {sorted(FP_RISKS)}")
    targets = _str_tuple(raw.get("targets", ["any"]), source, rule_id, "targets")
    if bad := set(targets) - TARGETS:
        raise _fail(source, rule_id, f"unknown target(s): {sorted(bad)}")
    files = _str_tuple(raw.get("files"), source, rule_id, "files")
    data = raw.get("data", {})
    if not isinstance(data, Mapping):
        raise _fail(source, rule_id, "'data' must be a mapping")
    return Rule(
        id=rule_id,
        scanner=scanner,
        name=str(raw["name"]),
        severity=severity,
        confidence=_confidence(raw["confidence"], source, rule_id),
        description=str(raw["description"]).strip(),
        remediation=str(raw["remediation"]).strip(),
        false_positive_risk=fp_risk,
        false_positive_notes=str(raw.get("false_positive_notes", "")).strip(),
        files=files,
        targets=targets,
        patterns=_compile(
            _str_tuple(raw.get("patterns"), source, rule_id, "patterns"), source, rule_id
        ),
        allow_inline_suppression=bool(raw.get("allow_inline_suppression", True)),
        data=dict(data),
        source=source,
        _file_spec=pathspec.GitIgnoreSpec.from_lines(files) if files else None,
    )


def parse_rules_document(
    text: str, source: str, known_scanners: Iterable[str] | None = None
) -> list[Rule]:
    try:
        doc = yaml.safe_load(text)
    except yaml.YAMLError as exc:
        raise RuleError(f"{source}: invalid YAML: {exc}") from exc
    if doc is None:
        return []
    items = doc.get("rules") if isinstance(doc, Mapping) else doc
    if not isinstance(items, list):
        raise RuleError(f"{source}: expected a top-level 'rules:' list")
    scanners = list(known_scanners) if known_scanners is not None else None
    return [parse_rule(item, source, scanners) for item in items]


def _builtin_documents() -> Iterator[tuple[str, str]]:
    root = resources.files("tracewire") / "rules"
    for entry in sorted(root.iterdir(), key=lambda e: e.name):
        if entry.name.endswith((".yaml", ".yml")):
            yield f"builtin:{entry.name}", entry.read_text(encoding="utf-8")


def _directory_documents(directory: Path) -> Iterator[tuple[str, str]]:
    if not directory.is_dir():
        raise RuleError(f"rules directory not found: {directory}")
    for path in sorted([*directory.glob("*.yaml"), *directory.glob("*.yml")]):
        yield str(path), path.read_text(encoding="utf-8")


def load_rules(
    extra_dirs: Sequence[Path] = (),
    known_scanners: Iterable[str] | None = None,
    include_builtin: bool = True,
) -> RuleSet:
    """Load built-in rules plus any rules from ``extra_dirs``; rule ids must be unique."""
    scanners = list(known_scanners) if known_scanners is not None else None
    docs: list[tuple[str, str]] = list(_builtin_documents()) if include_builtin else []
    for directory in extra_dirs:
        docs.extend(_directory_documents(directory))
    rules: list[Rule] = []
    seen: dict[str, str] = {}
    for source, text in docs:
        for rule in parse_rules_document(text, source, scanners):
            if rule.id in seen:
                raise RuleError(f"{source}: duplicate rule id {rule.id} (first in {seen[rule.id]})")
            seen[rule.id] = source
            rules.append(rule)
    return RuleSet(tuple(rules))
