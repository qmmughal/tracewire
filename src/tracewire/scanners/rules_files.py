"""rules_files: suspicious instructions in agent rules files and MCP configs."""

from __future__ import annotations

import base64
import binascii
import json
import re
from collections.abc import Iterator, Sequence

from tracewire.core.finding import Finding, Severity
from tracewire.core.redact import escape_invisible, truncate
from tracewire.core.rules import Rule
from tracewire.core.source import SourceFile
from tracewire.scanners import mcp_config
from tracewire.scanners.base import Scanner, make_finding

NAME = "rules_files"
NEGATION_RE = re.compile(r"(?i)\b(never|not|don'?t|avoid|must\s+not|no)\b[^.;:!?]{0,30}$")
_B64_EXCLUDE_PREFIX = re.compile(r"(?i)(sha\d{3}-|integrity|-----BEGIN)")
PRINTABLE_RATIO = 0.85


def _b64_pattern(min_length: int) -> re.Pattern[str]:
    return re.compile(
        rf"(?<![A-Za-z0-9+/=])[A-Za-z0-9+/]{{{min_length},}}={{0,2}}(?![A-Za-z0-9+/=])"
    )


def decode_base64_text(blob: str) -> str | None:
    """Decode ``blob`` if it is valid base64 of mostly printable UTF-8 text."""
    if re.fullmatch(r"[0-9a-fA-F]+", blob):
        return None  # hex digests are not base64 payloads
    padded = blob + "=" * (-len(blob) % 4)
    try:
        raw = base64.b64decode(padded, validate=True)
        text = raw.decode("utf-8")
    except (binascii.Error, UnicodeDecodeError, ValueError):
        return None
    if not text:
        return None
    printable = sum(1 for c in text if c.isprintable() or c in "\n\t")
    return text if printable / len(text) >= PRINTABLE_RATIO else None


def _negated(line: str, start: int) -> bool:
    return NEGATION_RE.search(line[:start]) is not None


def _window(line: str, start: int, width: int = 160) -> str:
    begin = max(0, start - 40)
    return line[begin : begin + width]


class RulesFilesScanner:
    name = NAME

    def __init__(self, rules: Sequence[Rule]) -> None:
        self.rules = tuple(rules)
        self.text_rules = tuple(r for r in self.rules if r.patterns)
        self.b64_rules = tuple(r for r in self.rules if r.data.get("detector") == "base64")
        self.mcp_rules = {str(r.data["check"]): r for r in self.rules if "check" in r.data}

    def applies_to(self, source: SourceFile) -> bool:
        return any(rule.matches_file(source.rel) for rule in self.rules)

    def scan(self, source: SourceFile) -> Iterator[Finding]:
        yield from self._scan_text(source)
        yield from self._scan_base64(source)
        yield from self._scan_mcp(source)

    # -- regex rules -----------------------------------------------------------------
    def _first_match(self, rule: Rule, line: str) -> re.Match[str] | None:
        guard = bool(rule.data.get("negation_guard"))
        for match in rule.search(line):
            if not (guard and _negated(line, match.start())):
                return match
        return None

    def _scan_text(self, source: SourceFile) -> Iterator[Finding]:
        rules = [r for r in self.text_rules if r.matches_file(source.rel)]
        if not rules:
            return
        for line_no, line in enumerate(source.lines, start=1):
            for rule in rules:
                match = self._first_match(rule, line)
                if match is not None:
                    yield make_finding(
                        rule,
                        source,
                        line_no,
                        _window(line, match.start()),
                        column=match.start() + 1,
                        properties={"match": truncate(match.group(0), 120)},
                    )

    # -- base64 ----------------------------------------------------------------------
    def _b64_finding(
        self, rule: Rule, source: SourceFile, line_no: int, line: str, match: re.Match[str]
    ) -> Finding | None:
        if _B64_EXCLUDE_PREFIX.search(line[: match.start()]):
            return None
        decoded = decode_base64_text(match.group(0))
        if decoded is None:
            return None
        keywords = [str(k) for k in rule.data.get("escalate_keywords", [])]
        hits = [k for k in keywords if k.lower() in decoded.lower()]
        preview = truncate(escape_invisible(" ".join(decoded.split())), 200)
        return make_finding(
            rule, source, line_no, truncate(match.group(0), 60),
            column=match.start() + 1,
            severity=Severity.HIGH if hits else None,
            confidence=min(1.0, rule.confidence + 0.25) if hits else None,
            description=f"{rule.description} Decoded preview: {truncate(preview, 120)!r}",
            properties={"decoded_preview": preview, "keywords": ",".join(hits)},
        )  # fmt: skip

    def _scan_base64(self, source: SourceFile) -> Iterator[Finding]:
        for rule in self.b64_rules:
            if not rule.matches_file(source.rel):
                continue
            pattern = _b64_pattern(int(rule.data.get("min_length", 40)))
            for line_no, line in enumerate(source.lines, start=1):
                for match in pattern.finditer(line):
                    finding = self._b64_finding(rule, source, line_no, line, match)
                    if finding is not None:
                        yield finding

    # -- MCP structure ---------------------------------------------------------------
    def _locate(self, source: SourceFile, server: str, needle: str) -> int:
        start = source.text.find(json.dumps(server))
        start = max(start, 0)
        for candidate in (json.dumps(needle)[1:-1], needle):
            offset = source.text.find(candidate, start)
            if offset != -1:
                return source.line_of_offset(offset)
        return source.line_of_offset(start)

    def _scan_mcp(self, source: SourceFile) -> Iterator[Finding]:
        active = {c: r for c, r in self.mcp_rules.items() if r.matches_file(source.rel)}
        if not active:
            return
        doc = mcp_config.loads_lenient(source.text)
        for issue in mcp_config.analyze(doc, frozenset(active)):
            rule = active[issue.check]
            line_no = self._locate(source, issue.server, issue.needle)
            yield make_finding(
                rule, source, line_no, source.line_at(line_no),
                description=f"{rule.description} Server '{issue.server}': {issue.detail}.",
                properties={"mcp_server": issue.server, "detail": truncate(issue.detail, 200)},
            )  # fmt: skip


def factory(rules: Sequence[Rule]) -> Scanner:
    return RulesFilesScanner(rules)
