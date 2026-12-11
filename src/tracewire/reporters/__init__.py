"""Output reporters (JSON, SARIF 2.1.0, CycloneDX 1.6, offline HTML)."""

from __future__ import annotations

from tracewire.reporters.base import Reporter
from tracewire.reporters.cyclonedx import CycloneDxReporter
from tracewire.reporters.html import HtmlReporter
from tracewire.reporters.json_report import JsonReporter
from tracewire.reporters.sarif import SarifReporter

REPORTERS: dict[str, Reporter] = {
    "json": JsonReporter(),
    "sarif": SarifReporter(),
    "cyclonedx": CycloneDxReporter(),
    "html": HtmlReporter(),
}


def get_reporter(fmt: str) -> Reporter:
    key = fmt.strip().lower()
    if key not in REPORTERS:
        allowed = ", ".join(REPORTERS)
        raise ValueError(f"unsupported format {fmt!r}; expected one of: {allowed}")
    return REPORTERS[key]


__all__ = ["REPORTERS", "Reporter", "get_reporter"]
