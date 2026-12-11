"""Inline suppression: ``tracewire:ignore TW-XXX-000`` on the same or preceding line.

Suppressions must name rule ids explicitly (a bare ``tracewire:ignore`` does nothing),
and rules may opt out with ``allow_inline_suppression: false``. Hidden-text and
agent-rules-file rules opt out, because an attacker who controls the file could
otherwise plant a suppression right next to their payload.
"""

from __future__ import annotations

import re

from tracewire.core.rules import Rule
from tracewire.core.source import SourceFile

_SUPPRESS_RE = re.compile(r"tracewire:ignore\s+((?:[A-Z][A-Z0-9-]+[\s,]*)+)")


def suppressed_ids(line: str) -> frozenset[str]:
    match = _SUPPRESS_RE.search(line)
    if match is None:
        return frozenset()
    return frozenset(tok for tok in re.split(r"[\s,]+", match.group(1)) if tok)


def is_suppressed(source: SourceFile, line_no: int, rule: Rule) -> bool:
    if not rule.allow_inline_suppression:
        return False
    for candidate in (line_no, line_no - 1):
        if rule.id in suppressed_ids(source.line_at(candidate)):
            return True
    return False
