"""Single-file offline HTML reporter built strictly with Python's standard library."""

from __future__ import annotations

import html
from datetime import UTC, datetime
from importlib import resources
from string import Template

from tracewire.core.engine import ScanResult
from tracewire.core.finding import Finding, Severity
from tracewire.core.rules import RuleSet


def _load_template() -> Template:
    tpl = resources.files("tracewire.reporters") / "templates" / "report.html"
    return Template(tpl.read_text(encoding="utf-8"))


def _render_finding(finding: Finding, rules: RuleSet) -> str:
    try:
        rule = rules.get(finding.rule_id)
        fp_risk = rule.false_positive_risk
    except KeyError:
        fp_risk = "unknown"

    loc = f"{finding.file}:{finding.line}"
    if finding.column is not None:
        loc += f":{finding.column}"

    props_parts = [
        f"<span><code>{html.escape(k)}={html.escape(v)}</code></span>"
        for k, v in sorted(finding.properties.items())
    ]
    props_html = f'<div class="small">{" &bull; ".join(props_parts)}</div>' if props_parts else ""
    sev = finding.severity.value

    return (
        f'<div class="card finding-card" data-severity="{html.escape(sev)}" '
        f'data-scanner="{html.escape(finding.scanner)}">'
        f'<div class="card-head">'
        f'<span class="pill sev-{html.escape(sev)}">{html.escape(sev.upper())}</span>'
        f"<strong>{html.escape(finding.rule_id)}</strong>"
        f'<span class="pill">{html.escape(finding.scanner)}</span>'
        f'<span class="small">confidence {finding.confidence:.2f} &bull; '
        f"FP risk: {html.escape(fp_risk)}</span>"
        f"</div>"
        f"<div><code>{html.escape(loc)}</code></div>"
        f"<p>{html.escape(finding.description)}</p>"
        f"<pre><code>{html.escape(finding.snippet)}</code></pre>"
        f'<div class="small"><strong>Remediation:</strong> '
        f"{html.escape(finding.remediation)}</div>"
        f"{props_html}"
        f"</div>"
    )


def _render_inventory(inventory: list[Finding]) -> str:
    if not inventory:
        return '<p class="empty">No AI integrations detected.</p>'
    rows: list[str] = []
    for item in inventory:
        provider = item.properties.get("provider", "-")
        kind = item.properties.get("kind", "-")
        detail = (
            item.properties.get("model")
            or item.properties.get("package")
            or item.properties.get("mcp_server")
            or item.properties.get("symbol")
            or item.properties.get("endpoint")
            or "-"
        )
        version = item.properties.get("version", "")
        if version:
            detail = f"{detail} ({version})"
        rows.append(
            "<tr>"
            f"<td>{html.escape(provider)}</td>"
            f"<td>{html.escape(kind)}</td>"
            f"<td><code>{html.escape(detail)}</code></td>"
            f"<td><code>{html.escape(item.file)}:{item.line}</code></td>"
            f"<td>{item.confidence:.2f}</td>"
            "</tr>"
        )
    return (
        "<table><thead><tr>"
        "<th>Provider</th><th>Kind</th><th>Detail</th><th>Location</th><th>Confidence</th>"
        "</tr></thead><tbody>" + "".join(rows) + "</tbody></table>"
    )


class HtmlReporter:
    name = "html"

    def render(self, result: ScanResult) -> str:
        counts = result.count_by_severity()
        sec = result.security_findings
        scanners = sorted({f.scanner for f in sec})
        scanner_opts = "".join(
            f'<option value="{html.escape(s)}">{html.escape(s)}</option>' for s in scanners
        )
        findings_html = (
            "".join(_render_finding(f, result.rules) for f in sec)
            if sec
            else '<p class="empty">No security findings detected.</p>'
        )
        template = _load_template()
        return template.substitute(
            root_name=html.escape(result.root.name or result.root.as_posix()),
            root_path=html.escape(result.root.as_posix()),
            timestamp=datetime.now(UTC).strftime("%Y-%m-%d %H:%M:%S UTC"),
            version=html.escape(result.version),
            files_scanned=str(result.stats.walk.files_yielded),
            suppressed=str(result.stats.suppressed),
            count_critical=str(counts[Severity.CRITICAL]),
            count_high=str(counts[Severity.HIGH]),
            count_medium=str(counts[Severity.MEDIUM]),
            count_low=str(counts[Severity.LOW]),
            count_info=str(counts[Severity.INFO]),
            scanner_options=scanner_opts,
            findings_html=findings_html,
            inventory_html=_render_inventory(result.inventory),
        )
