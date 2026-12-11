"""Reporter protocol shared by all output formats."""

from __future__ import annotations

from typing import Protocol

from tracewire.core.engine import ScanResult


class Reporter(Protocol):
    name: str

    def render(self, result: ScanResult) -> str: ...
