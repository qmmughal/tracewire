"""Pytest plugin that always writes HTML, JSON, and Markdown test reports after a run."""

from __future__ import annotations

import html
import json
import platform
import time
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import pytest

OUTCOMES = ("passed", "failed", "skipped", "error")


@dataclass(frozen=True, slots=True)
class TestCaseRecord:
    __test__ = False
    nodeid: str
    outcome: str
    duration: float
    message: str = ""


@dataclass(frozen=True, slots=True)
class TestReportData:
    __test__ = False
    generated_at: str
    python_version: str
    exit_status: int
    duration: float
    counts: dict[str, int]
    tests: list[TestCaseRecord]


def render_json(data: TestReportData) -> str:
    payload = {
        "generated_at": data.generated_at,
        "python_version": data.python_version,
        "exit_status": data.exit_status,
        "duration_seconds": round(data.duration, 4),
        "summary": {
            "total": len(data.tests),
            **{k: data.counts.get(k, 0) for k in OUTCOMES},
        },
        "tests": [
            {
                "nodeid": t.nodeid,
                "outcome": t.outcome,
                "duration_seconds": round(t.duration, 4),
                **({"message": t.message} if t.message else {}),
            }
            for t in data.tests
        ],
    }
    return json.dumps(payload, indent=2, ensure_ascii=False) + "\n"


def render_markdown(data: TestReportData) -> str:
    status_label = "PASSED" if data.exit_status == 0 else f"FAILED (exit {data.exit_status})"
    lines = [
        f"## tracewire Test Report — {status_label}",
        "",
        f"- **Generated:** {data.generated_at}",
        f"- **Python:** {data.python_version}",
        f"- **Duration:** {data.duration:.2f}s",
        "",
        "| Total | Passed | Failed | Skipped | Error |",
        "| ---: | ---: | ---: | ---: | ---: |",
        (
            f"| {len(data.tests)} "
            f"| {data.counts.get('passed', 0)} "
            f"| {data.counts.get('failed', 0)} "
            f"| {data.counts.get('skipped', 0)} "
            f"| {data.counts.get('error', 0)} |"
        ),
        "",
    ]
    failures = [t for t in data.tests if t.outcome in {"failed", "error"}]
    if failures:
        lines.append("### Failures & Errors")
        lines.append("")
        for rec in failures:
            lines.append(f"- `{rec.nodeid}` ({rec.outcome}, {rec.duration:.3f}s)")
            if rec.message:
                first_line = rec.message.strip().splitlines()[-1]
                lines.append(f"  - `{first_line}`")
        lines.append("")
    return "\n".join(lines)


def _render_html_row(rec: TestCaseRecord) -> str:
    msg_html = ""
    if rec.message:
        msg_html = (
            f"<details><summary>Details</summary>"
            f"<pre><code>{html.escape(rec.message)}</code></pre></details>"
        )
    outcome = html.escape(rec.outcome)
    return (
        f'<tr class="test-row" data-outcome="{outcome}">'
        f'<td><span class="pill out-{outcome}">{outcome.upper()}</span></td>'
        f"<td><code>{html.escape(rec.nodeid)}</code>{msg_html}</td>"
        f"<td>{rec.duration * 1000:.1f} ms</td>"
        "</tr>"
    )


def render_html(data: TestReportData) -> str:
    status_label = "PASSED" if data.exit_status == 0 else f"FAILED (exit {data.exit_status})"
    rows_html = "".join(_render_html_row(t) for t in data.tests)
    if not rows_html:
        rows_html = '<tr><td colspan="3" class="empty">No tests collected.</td></tr>'
    return f"""<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1.0" />
  <title>tracewire Test Report — {html.escape(status_label)}</title>
  <style>
    :root {{
      --bg: #0d1117;
      --surface: #161b22;
      --border: #30363d;
      --text: #e6edf3;
      --muted: #8b949e;
      --passed: #3fb950;
      --failed: #f85149;
      --skipped: #d29922;
      --error: #f0883e;
    }}
    * {{ box-sizing: border-box; }}
    body {{
      margin: 0;
      padding: 2rem;
      background: var(--bg);
      color: var(--text);
      font-family: ui-sans-serif, system-ui, -apple-system, Segoe UI, Roboto, sans-serif;
      line-height: 1.5;
    }}
    header {{
      border-bottom: 1px solid var(--border);
      padding-bottom: 1rem;
      margin-bottom: 1.5rem;
    }}
    h1 {{ margin: 0 0 0.25rem; font-size: 1.45rem; }}
    .meta {{ color: var(--muted); font-size: 0.9rem; }}
    .badges {{ display: flex; flex-wrap: wrap; gap: 0.75rem; margin: 1rem 0 1.5rem; }}
    .badge {{
      background: var(--surface);
      border: 1px solid var(--border);
      border-radius: 6px;
      padding: 0.5rem 0.9rem;
      min-width: 105px;
    }}
    .badge .label {{ font-size: 0.75rem; text-transform: uppercase; color: var(--muted); }}
    .badge .value {{ font-size: 1.3rem; font-weight: 700; }}
    .out-passed {{ color: var(--passed); }}
    .out-failed {{ color: var(--failed); }}
    .out-skipped {{ color: var(--skipped); }}
    .out-error {{ color: var(--error); }}
    .controls {{ display: flex; flex-wrap: wrap; gap: 0.75rem; margin-bottom: 1rem; }}
    select, input {{
      background: var(--surface);
      color: var(--text);
      border: 1px solid var(--border);
      border-radius: 6px;
      padding: 0.45rem 0.7rem;
      font-size: 0.9rem;
    }}
    table {{
      width: 100%;
      border-collapse: collapse;
      background: var(--surface);
      border: 1px solid var(--border);
      border-radius: 6px;
      overflow: hidden;
      font-size: 0.9rem;
    }}
    th, td {{
      padding: 0.55rem 0.75rem;
      border-bottom: 1px solid var(--border);
      text-align: left;
      vertical-align: top;
    }}
    th {{ background: #1c2128; color: var(--muted); font-weight: 600; }}
    .pill {{
      display: inline-block;
      padding: 0.12rem 0.5rem;
      border-radius: 999px;
      font-size: 0.75rem;
      font-weight: 600;
      border: 1px solid var(--border);
    }}
    pre {{
      background: var(--bg);
      border: 1px solid var(--border);
      border-radius: 4px;
      padding: 0.6rem 0.75rem;
      overflow-x: auto;
      font-size: 0.82rem;
      margin: 0.4rem 0 0;
    }}
    code {{ font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; }}
    .empty {{ color: var(--muted); font-style: italic; }}
  </style>
</head>
<body>
  <header>
    <h1>tracewire Test Report &mdash; {html.escape(status_label)}</h1>
    <div class="meta">
      Generated: {html.escape(data.generated_at)} &bull;
      Python: {html.escape(data.python_version)} &bull;
      Duration: {data.duration:.2f}s
    </div>
  </header>

  <section class="badges">
    <div class="badge">
      <div class="label">Total</div>
      <div class="value">{len(data.tests)}</div>
    </div>
    <div class="badge">
      <div class="label">Passed</div>
      <div class="value out-passed">{data.counts.get("passed", 0)}</div>
    </div>
    <div class="badge">
      <div class="label">Failed</div>
      <div class="value out-failed">{data.counts.get("failed", 0)}</div>
    </div>
    <div class="badge">
      <div class="label">Skipped</div>
      <div class="value out-skipped">{data.counts.get("skipped", 0)}</div>
    </div>
    <div class="badge">
      <div class="label">Error</div>
      <div class="value out-error">{data.counts.get("error", 0)}</div>
    </div>
  </section>

  <div class="controls">
    <select id="outcomeFilter" aria-label="Filter by outcome">
      <option value="">All outcomes</option>
      <option value="passed">Passed</option>
      <option value="failed">Failed</option>
      <option value="skipped">Skipped</option>
      <option value="error">Error</option>
    </select>
    <input
      id="textFilter"
      type="search"
      placeholder="Search test nodeid..."
      aria-label="Search tests"
    />
  </div>

  <table>
    <thead><tr><th>Outcome</th><th>Test</th><th>Duration</th></tr></thead>
    <tbody>{rows_html}</tbody>
  </table>

  <script>
    (function () {{
      var sel = document.getElementById("outcomeFilter");
      var txt = document.getElementById("textFilter");
      var rows = document.querySelectorAll(".test-row");
      function applyFilters() {{
        var o = sel.value;
        var q = txt.value.toLowerCase();
        for (var i = 0; i < rows.length; i++) {{
          var row = rows[i];
          var ok = (!o || row.dataset.outcome === o) &&
                   (!q || row.textContent.toLowerCase().indexOf(q) !== -1);
          row.style.display = ok ? "" : "none";
        }}
      }}
      sel.addEventListener("change", applyFilters);
      txt.addEventListener("input", applyFilters);
    }})();
  </script>
</body>
</html>
"""


def write_reports(data: TestReportData, out_dir: Path) -> list[Path]:
    out_dir.mkdir(parents=True, exist_ok=True)
    targets = [
        (out_dir / "test-report.json", render_json(data)),
        (out_dir / "test-report.html", render_html(data)),
        (out_dir / "test-report.md", render_markdown(data)),
    ]
    written: list[Path] = []
    for path, content in targets:
        path.write_text(content, encoding="utf-8", newline="\n")
        written.append(path)
    return written


class TestReportPlugin:
    """Collect per-test results and always write reports at session finish."""

    __test__ = False

    def __init__(self, out_dir: Path) -> None:
        self.out_dir = out_dir
        self._started = time.monotonic()
        self._records: dict[str, TestCaseRecord] = {}
        self._written: list[Path] = []

    def pytest_runtest_logreport(self, report: pytest.TestReport) -> None:
        nodeid = report.nodeid
        duration = float(getattr(report, "duration", 0.0))
        msg = report.longreprtext if report.failed or report.skipped else ""
        if report.when == "call":
            self._records[nodeid] = TestCaseRecord(nodeid, report.outcome, duration, msg)
        elif report.when == "setup":
            if report.skipped:
                self._records.setdefault(nodeid, TestCaseRecord(nodeid, "skipped", duration, msg))
            elif report.failed:
                self._records[nodeid] = TestCaseRecord(nodeid, "error", duration, msg)
        elif report.when == "teardown" and report.failed:
            prev = self._records.get(nodeid)
            if prev is None or prev.outcome == "passed":
                self._records[nodeid] = TestCaseRecord(nodeid, "error", duration, msg)

    def pytest_sessionfinish(self, session: pytest.Session, exitstatus: int) -> None:
        _ = session
        records = list(self._records.values())
        counts = dict.fromkeys(OUTCOMES, 0)
        for rec in records:
            counts[rec.outcome] = counts.get(rec.outcome, 0) + 1
        data = TestReportData(
            generated_at=datetime.now(UTC).strftime("%Y-%m-%d %H:%M:%S UTC"),
            python_version=platform.python_version(),
            exit_status=int(exitstatus),
            duration=max(0.0, time.monotonic() - self._started),
            counts=counts,
            tests=records,
        )
        self._written = write_reports(data, self.out_dir)

    def pytest_terminal_summary(self, terminalreporter: Any) -> None:
        if self._written:
            files = ", ".join(p.name for p in self._written)
            terminalreporter.write_line(f"Test reports written to {self.out_dir} ({files})")
