"""hidden_text: zero-width, bidi-override, and Unicode tag characters in any text file."""

from __future__ import annotations

import re
from collections.abc import Iterator, Mapping, Sequence
from dataclasses import dataclass, field
from typing import Any

import pathspec

from tracewire.core.finding import Finding, Severity
from tracewire.core.redact import truncate
from tracewire.core.rules import Rule
from tracewire.core.source import SourceFile
from tracewire.scanners.base import Scanner, make_finding

NAME = "hidden_text"
TAG_BASE = 0xE0000
BOM = 0xFEFF
ZWJ = 0x200D
_RANGE_RE = re.compile(r"^U\+([0-9A-Fa-f]{4,6})(?:-U\+([0-9A-Fa-f]{4,6}))?$")
_EMOJI_MODIFIERS = frozenset({0xFE0F, *range(0x1F3FB, 0x1F400)})


def parse_ranges(items: Sequence[str]) -> list[tuple[int, int]]:
    out: list[tuple[int, int]] = []
    for item in items:
        match = _RANGE_RE.match(item.strip())
        if match is None:
            raise ValueError(f"invalid codepoint range {item!r}; use 'U+XXXX' or 'U+XXXX-U+YYYY'")
        lo = int(match.group(1), 16)
        hi = int(match.group(2) or match.group(1), 16)
        if hi < lo:
            raise ValueError(f"range {item!r} is reversed")
        out.append((lo, hi))
    return out


@dataclass(frozen=True, slots=True)
class Escalation:
    spec: pathspec.GitIgnoreSpec | None
    severity: Severity | None
    boost: float

    @classmethod
    def from_data(cls, raw: Mapping[str, Any] | None) -> Escalation:
        if not raw:
            return cls(None, None, 0.0)
        files = [str(f) for f in raw.get("files", [])]
        sev = raw.get("severity")
        return cls(
            pathspec.GitIgnoreSpec.from_lines(files) if files else None,
            Severity.parse(str(sev)) if sev else None,
            float(raw.get("confidence_boost", 0.0)),
        )

    def applies(self, rel: str) -> bool:
        return self.spec is not None and self.spec.match_file(rel)


@dataclass(slots=True)
class LineHit:
    """All invisible characters a single rule matched on a single line."""

    first_col: int
    codepoints: list[int] = field(default_factory=list)
    decoded: list[str] = field(default_factory=list)


def _is_emoji(cp: int) -> bool:
    return cp >= 0x1F000 or 0x2600 <= cp <= 0x27BF or 0x2B00 <= cp <= 0x2BFF


def _is_emoji_zwj(line: str, idx: int) -> bool:
    """True when a ZWJ sits between two emoji (e.g. family/profession sequences)."""
    before = idx - 1
    while before >= 0 and ord(line[before]) in _EMOJI_MODIFIERS:
        before -= 1
    after = idx + 1
    return (
        before >= 0
        and after < len(line)
        and _is_emoji(ord(line[before]))
        and (_is_emoji(ord(line[after])))
    )


def _in_emoji_flag(line: str, idx: int, anchors: frozenset[int]) -> bool:
    """True when a tag char belongs to a tag sequence that started on an anchor emoji."""
    j = idx - 1
    while j >= 0 and TAG_BASE <= ord(line[j]) <= TAG_BASE + 0x7F:
        j -= 1
    return j >= 0 and ord(line[j]) in anchors


def _decode_tag(cp: int) -> str:
    value = cp - TAG_BASE
    return chr(value) if 0x20 <= value <= 0x7E else ""


class HiddenTextScanner:
    name = NAME

    def __init__(self, rules: Sequence[Rule]) -> None:
        self.rules = tuple(rules)
        self._by_cp: dict[int, Rule] = {}
        self._escalation: dict[str, Escalation] = {}
        self._anchors: dict[str, frozenset[int]] = {}
        for rule in self.rules:
            for lo, hi in parse_ranges(rule.data.get("ranges", [])):
                for cp in range(lo, hi + 1):
                    self._by_cp.setdefault(cp, rule)
            self._escalation[rule.id] = Escalation.from_data(rule.data.get("escalate"))
            anchors = parse_ranges(rule.data.get("ignore_after", []))
            self._anchors[rule.id] = frozenset(cp for lo, hi in anchors for cp in range(lo, hi + 1))

    def applies_to(self, source: SourceFile) -> bool:
        return bool(self._by_cp)

    def _skip(self, rule: Rule, line: str, idx: int, line_no: int) -> bool:
        cp = ord(line[idx])
        if cp == BOM and line_no == 1 and idx == 0:
            return True
        if cp == ZWJ and _is_emoji_zwj(line, idx):
            return True
        anchors = self._anchors.get(rule.id, frozenset())
        return bool(anchors) and _in_emoji_flag(line, idx, anchors)

    def _line_hits(self, line: str, line_no: int) -> dict[str, tuple[Rule, LineHit]]:
        hits: dict[str, tuple[Rule, LineHit]] = {}
        for idx, char in enumerate(line):
            rule = self._by_cp.get(ord(char))
            if rule is None or self._skip(rule, line, idx, line_no):
                continue
            _, hit = hits.setdefault(rule.id, (rule, LineHit(first_col=idx + 1)))
            hit.codepoints.append(ord(char))
            if rule.data.get("decode_tags"):
                hit.decoded.append(_decode_tag(ord(char)))
        return hits

    def _finding(self, source: SourceFile, line_no: int, rule: Rule, hit: LineHit) -> Finding:
        unique = sorted(set(hit.codepoints))
        props = {
            "count": str(len(hit.codepoints)),
            "codepoints": ",".join(f"U+{cp:04X}" for cp in unique[:8]),
        }
        description = rule.description
        decoded = "".join(hit.decoded).strip()
        if decoded:
            props["decoded"] = truncate(decoded, 300)
            description = f"{rule.description} Decoded hidden text: {truncate(decoded, 160)!r}"
        severity, confidence = rule.severity, rule.confidence
        escalation = self._escalation[rule.id]
        if escalation.applies(source.rel):
            severity = escalation.severity or severity
            confidence = min(1.0, confidence + escalation.boost)
            props["escalated"] = "agent-instruction-file"
        line = source.line_at(line_no)
        start = max(0, hit.first_col - 60)
        return make_finding(
            rule, source, line_no, line[start : start + 160],
            column=hit.first_col, severity=severity, confidence=confidence,
            description=description, properties=props,
        )  # fmt: skip

    def scan(self, source: SourceFile) -> Iterator[Finding]:
        for line_no, line in enumerate(source.lines, start=1):
            if line.isascii():
                continue
            for rule, hit in self._line_hits(line, line_no).values():
                if rule.matches_file(source.rel):
                    yield self._finding(source, line_no, rule, hit)


def factory(rules: Sequence[Rule]) -> Scanner:
    return HiddenTextScanner(rules)
