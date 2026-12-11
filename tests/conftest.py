"""Shared fixtures. A network guard is active for every test: tracewire must stay offline."""

from __future__ import annotations

import os
import shutil
import socket
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import pytest
from tests.report_plugin import TestReportPlugin

FIXTURES = Path(__file__).parent / "fixtures"
ROOT = Path(__file__).parent.parent


class NetworkAccessError(RuntimeError):
    pass


def _blocked(*_args: Any, **_kwargs: Any) -> Any:
    raise NetworkAccessError("tracewire attempted network access during tests")


def pytest_addoption(parser: pytest.Parser) -> None:
    group = parser.getgroup("tracewire")
    group.addoption(
        "--report-dir",
        action="store",
        default=None,
        help="Directory for end-of-run test reports (default: ./reports).",
    )
    group.addoption(
        "--no-test-report",
        action="store_true",
        default=False,
        help="Disable automatic end-of-run test report generation.",
    )


def pytest_configure(config: pytest.Config) -> None:
    if config.getoption("--no-test-report") or getattr(config.option, "collectonly", False):
        return
    raw_dir = config.getoption("--report-dir") or os.environ.get("TRACEWIRE_TEST_REPORT_DIR")
    out_dir = Path(raw_dir) if raw_dir else ROOT / "reports"
    config.pluginmanager.register(TestReportPlugin(out_dir), "tracewire_test_report")


@pytest.fixture(autouse=True)
def no_network(monkeypatch: pytest.MonkeyPatch) -> Iterator[None]:
    monkeypatch.setattr(socket, "socket", _blocked)
    monkeypatch.setattr(socket, "create_connection", _blocked)
    monkeypatch.setattr(socket, "getaddrinfo", _blocked)
    yield


@pytest.fixture
def clean_repo(tmp_path: Path) -> Path:
    dest = tmp_path / "clean_repo"
    shutil.copytree(FIXTURES / "clean_repo", dest)
    return dest


@pytest.fixture
def poisoned_repo(tmp_path: Path) -> Path:
    dest = tmp_path / "poisoned_repo"
    shutil.copytree(ROOT / "examples" / "poisoned-repo", dest)
    return dest
