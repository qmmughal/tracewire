from __future__ import annotations

import json
import os
import re
import subprocess
import sys
from pathlib import Path

from tests.report_plugin import (
    TestCaseRecord,
    TestReportData,
    render_html,
    render_json,
    render_markdown,
    write_reports,
)

REPO_ROOT = Path(__file__).resolve().parent.parent


def _sample_data() -> TestReportData:
    return TestReportData(
        generated_at="2026-12-12 00:00:00 UTC",
        python_version="3.12.10",
        exit_status=1,
        duration=1.25,
        counts={"passed": 1, "failed": 1, "skipped": 0, "error": 0},
        tests=[
            TestCaseRecord("tests/test_ok.py::test_pass", "passed", 0.01),
            TestCaseRecord(
                "tests/test_bad.py::test_fail",
                "failed",
                0.02,
                "AssertionError: <script>alert(1)</script>",
            ),
        ],
    )


def test_renderers_and_html_escaping(tmp_path: Path) -> None:
    data = _sample_data()

    parsed = json.loads(render_json(data))
    assert parsed["exit_status"] == 1
    assert parsed["summary"] == {"total": 2, "passed": 1, "failed": 1, "skipped": 0, "error": 0}
    assert len(parsed["tests"]) == 2

    md = render_markdown(data)
    assert "FAILED (exit 1)" in md
    assert "tests/test_bad.py::test_fail" in md

    doc = render_html(data)
    assert doc.lstrip().startswith("<!DOCTYPE html>")
    assert "&lt;script&gt;alert(1)&lt;/script&gt;" in doc
    assert "<script>alert(1)</script>" not in doc
    assert not re.search(r"<(?:script|link|img)[^>]*(?:src|href)\s*=\s*[\"']https?://", doc, re.I)

    paths = write_reports(data, tmp_path / "out")
    assert {p.name for p in paths} == {"test-report.json", "test-report.html", "test-report.md"}
    assert all(p.is_file() for p in paths)


def test_pytest_always_writes_reports_even_on_failure(tmp_path: Path) -> None:
    mini = tmp_path / "test_mini.py"
    mini.write_text(
        "def test_one():\n    assert True\n\ndef test_two():\n    assert False\n",
        encoding="utf-8",
    )
    report_dir = tmp_path / "rep"
    env = dict(os.environ)
    env["PYTHONPATH"] = str(REPO_ROOT)
    proc = subprocess.run(  # noqa: S603
        [
            sys.executable,
            "-m",
            "pytest",
            str(mini),
            "-p",
            "tests.conftest",
            "--report-dir",
            str(report_dir),
            "-o",
            "addopts=",
        ],
        cwd=tmp_path,
        env=env,
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode == 1
    assert (report_dir / "test-report.html").is_file()
    assert (report_dir / "test-report.md").is_file()
    json_path = report_dir / "test-report.json"
    assert json_path.is_file()
    summary = json.loads(json_path.read_text(encoding="utf-8"))["summary"]
    assert summary["total"] == 2
    assert summary["passed"] == 1
    assert summary["failed"] == 1
