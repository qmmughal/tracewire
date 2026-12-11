"""secrets: detect hardcoded AI provider API keys without ever exposing the full secret."""

from __future__ import annotations

import re
from collections.abc import Iterator, Sequence

from tracewire.core.finding import Finding
from tracewire.core.redact import redact_in_line, redact_secret
from tracewire.core.rules import Rule
from tracewire.core.source import SourceFile
from tracewire.scanners.base import Scanner, make_finding

NAME = "secrets"

_PLACEHOLDER_MARKERS = ("YOUR_", "REPLACE_", "INSERT_", "DUMMY", "<YOUR", "TODO", "CHANGEME")
_PREFIX_STRIP_RE = re.compile(
    r"^(?:sk-(?:proj|svcacct|admin|ant-api\d+|ant)-|sk-|hf_|AIza|gsk_|r8_|pplx-|AKIA|ASIA)"
)


def _is_placeholder(secret: str) -> bool:
    upper = secret.upper()
    if any(marker in upper for marker in _PLACEHOLDER_MARKERS):
        return True
    tail = _PREFIX_STRIP_RE.sub("", secret)
    return len(set(tail)) < 4


def _extracted_secret(match: re.Match[str]) -> str:
    if match.lastindex and match.lastindex >= 1:
        for idx in range(1, match.lastindex + 1):
            grp = match.group(idx)
            if grp:
                return grp
    return match.group(0)


class SecretsScanner:
    name = NAME

    def __init__(self, rules: Sequence[Rule]) -> None:
        self.rules = tuple(rules)
        self._context: dict[str, re.Pattern[str]] = {}
        for rule in self.rules:
            ctx = rule.data.get("context_pattern")
            if ctx:
                self._context[rule.id] = re.compile(str(ctx))

    def applies_to(self, source: SourceFile) -> bool:
        return bool(self.rules)

    def _context_ok(self, rule: Rule, source: SourceFile) -> bool:
        ctx = self._context.get(rule.id)
        return ctx is None or ctx.search(source.text) is not None

    def scan(self, source: SourceFile) -> Iterator[Finding]:
        active = [
            r for r in self.rules if r.matches_file(source.rel) and self._context_ok(r, source)
        ]
        if not active:
            return
        for line_no, line in enumerate(source.lines, start=1):
            hits: list[tuple[Rule, int, str, int, str]] = []
            seen_pos: set[tuple[str, int]] = set()
            for rule in active:
                keep = int(rule.data.get("keep_prefix", 6))
                for match in rule.search(line):
                    secret = _extracted_secret(match)
                    if _is_placeholder(secret):
                        continue
                    key = (rule.id, match.start())
                    if key in seen_pos:
                        continue
                    seen_pos.add(key)
                    provider = str(rule.data.get("provider", "ai"))
                    hits.append((rule, match.start() + 1, secret, keep, provider))
            if not hits:
                continue
            safe_line = line
            for _, _, secret, keep, _ in hits:
                safe_line = redact_in_line(safe_line, secret, keep=keep)
            for rule, col, secret, keep, provider in hits:
                redacted = redact_secret(secret, keep=keep)
                yield make_finding(
                    rule,
                    source,
                    line_no,
                    safe_line,
                    column=col,
                    properties={"provider": provider, "redacted_prefix": redacted},
                )


def factory(rules: Sequence[Rule]) -> Scanner:
    return SecretsScanner(rules)
