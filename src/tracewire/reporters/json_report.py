"""Native JSON reporter."""

from __future__ import annotations

import json
from typing import Any

from tracewire.core.engine import ScanResult


class JsonReporter:
    name = "json"

    def render(self, result: ScanResult) -> str:
        counts = result.count_by_severity()
        payload: dict[str, Any] = {
            "schema_version": "1.0",
            "tool": {"name": "tracewire", "version": result.version},
            "root": result.root.as_posix(),
            "summary": {
                "files_scanned": result.stats.walk.files_yielded,
                "files_skipped": (
                    result.stats.walk.skipped_ignored
                    + result.stats.walk.skipped_binary
                    + result.stats.walk.skipped_large
                    + result.stats.walk.skipped_symlink
                    + result.stats.walk.skipped_unreadable
                ),
                "suppressed": result.stats.suppressed,
                "security_findings": len(result.security_findings),
                "inventory_items": len(result.inventory),
                "by_severity": {sev.value: counts[sev] for sev in counts},
                "errors": list(result.stats.errors),
            },
            "inventory": [f.to_dict() for f in result.inventory],
            "findings": [f.to_dict() for f in result.security_findings],
        }
        return json.dumps(payload, indent=2, ensure_ascii=False) + "\n"
