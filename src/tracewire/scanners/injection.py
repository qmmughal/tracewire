"""injection: detect prompt-injection patterns in comments, docstrings, strings, and docs."""

from __future__ import annotations

import re
from collections.abc import Iterator, Sequence

import pathspec

from tracewire.core.finding import Finding
from tracewire.core.redact import truncate
from tracewire.core.rules import Rule
from tracewire.core.source import SourceFile
from tracewire.parsing.extract import extract_file
from tracewire.scanners.base import Scanner, make_finding

NAME = "injection"

# Agent rules files are scanned with stricter rules by `rules_files`.
_AGENT_RULES_SPEC = pathspec.GitIgnoreSpec.from_lines(
    [
        "CLAUDE.md",
        "CLAUDE.local.md",
        "AGENTS.md",
        "GEMINI.md",
        ".cursorrules",
        ".windsurfrules",
        ".clinerules",
        ".cursor/rules/**",
        ".windsurf/rules/**",
        ".github/copilot-instructions.md",
        ".github/instructions/**",
        ".github/prompts/**",
    ]
)

_HTML_COMMENT_RE = re.compile(r"<!--[\s\S]*?-->")


class InjectionScanner:
    name = NAME

    def __init__(self, rules: Sequence[Rule]) -> None:
        self.rules = tuple(rules)

    def applies_to(self, source: SourceFile) -> bool:
        if not self.rules or _AGENT_RULES_SPEC.match_file(source.rel):
            return False
        return source.language is not None or source.is_document

    def scan(self, source: SourceFile) -> Iterator[Finding]:
        active = [r for r in self.rules if r.matches_file(source.rel)]
        if not active:
            return
        if source.language is not None:
            yield from self._scan_code(source, active)
        elif source.is_document:
            yield from self._scan_document(source, active)

    def _scan_code(self, source: SourceFile, active: list[Rule]) -> Iterator[Finding]:
        parsed = extract_file(source)
        if parsed is None:
            return
        seen: set[tuple[str, int]] = set()
        for span in parsed.spans:
            for rule in active:
                if not rule.targets_kind(span.kind):
                    continue
                for match in rule.search(span.text):
                    line_no = span.line + span.text.count("\n", 0, match.start())
                    key = (rule.id, line_no)
                    if key in seen:
                        continue
                    seen.add(key)
                    conf = rule.confidence * (0.8 if parsed.fallback else 1.0)
                    props = {"target": span.kind, "match": truncate(match.group(0), 120)}
                    if parsed.fallback:
                        props["parser"] = "regex-fallback"
                    snippet = source.line_at(line_no) or match.group(0)
                    yield make_finding(
                        rule,
                        source,
                        line_no,
                        snippet,
                        confidence=conf,
                        properties=props,
                    )

    def _scan_document(self, source: SourceFile, active: list[Rule]) -> Iterator[Finding]:
        doc_rules = [r for r in active if r.targets_kind("markdown")]
        if not doc_rules:
            return
        seen: set[tuple[str, int]] = set()

        def emit_if_new(
            rule: Rule, line_no: int, match: re.Match[str], target: str
        ) -> Finding | None:
            key = (rule.id, line_no)
            if key in seen:
                return None
            seen.add(key)
            conf = max(0.1, round(rule.confidence - 0.1, 3))
            snippet = source.line_at(line_no) or match.group(0)
            return make_finding(
                rule,
                source,
                line_no,
                snippet,
                column=match.start() + 1 if "\n" not in match.group(0) else None,
                confidence=conf,
                properties={"target": target, "match": truncate(match.group(0), 120)},
            )

        # Scan multi-line HTML comments first so split directives match across newlines.
        for comment in _HTML_COMMENT_RE.finditer(source.text):
            base_line = source.line_of_offset(comment.start())
            block = comment.group(0)
            for rule in doc_rules:
                for match in rule.search(block):
                    line_no = base_line + block.count("\n", 0, match.start())
                    if (f := emit_if_new(rule, line_no, match, "markdown")) is not None:
                        yield f

        for line_no, line in enumerate(source.lines, start=1):
            for rule in doc_rules:
                for match in rule.search(line):
                    if (f := emit_if_new(rule, line_no, match, "markdown")) is not None:
                        yield f


def factory(rules: Sequence[Rule]) -> Scanner:
    return InjectionScanner(rules)
