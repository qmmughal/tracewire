"""Shared fixtures. A network guard is active for every test: tracewire must stay offline."""

from __future__ import annotations

import shutil
import socket
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import pytest

FIXTURES = Path(__file__).parent / "fixtures"
ROOT = Path(__file__).parent.parent


class NetworkAccessError(RuntimeError):
    pass


def _blocked(*_args: Any, **_kwargs: Any) -> Any:
    raise NetworkAccessError("tracewire attempted network access during tests")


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
