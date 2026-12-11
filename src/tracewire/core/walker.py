"""Streaming repository walker.

Yields candidate files lazily so huge repositories are never materialised in memory.
Skips VCS/dependency directories, symlinks, binaries, oversized files, and anything
excluded by ``.gitignore`` (nested files honoured) or ``.tracewireignore``.
"""

from __future__ import annotations

import os
from collections.abc import Iterator
from dataclasses import dataclass, field
from pathlib import Path

import pathspec

DEFAULT_MAX_FILE_SIZE = 2 * 1024 * 1024
SNIFF_BYTES = 8192

SKIP_DIRS = frozenset(
    {
        ".git", ".hg", ".svn", "node_modules", "__pycache__", ".venv", "venv",
        ".tox", ".mypy_cache", ".ruff_cache", ".pytest_cache", ".idea",
    }
)  # fmt: skip

BINARY_EXTENSIONS = frozenset(
    {
        ".png", ".jpg", ".jpeg", ".gif", ".bmp", ".ico", ".webp", ".pdf", ".zip",
        ".gz", ".tgz", ".bz2", ".xz", ".7z", ".rar", ".jar", ".war", ".class",
        ".exe", ".dll", ".so", ".dylib", ".o", ".a", ".lib", ".pyc", ".pyo",
        ".whl", ".egg", ".bin", ".dat", ".db", ".sqlite", ".woff", ".woff2",
        ".ttf", ".otf", ".eot", ".mp3", ".mp4", ".mov", ".avi", ".wav", ".flac",
        ".onnx", ".pt", ".pth", ".safetensors", ".gguf", ".h5", ".pkl", ".npy",
        ".parquet", ".nupkg", ".snk", ".pfx",
    }
)  # fmt: skip

TRACEWIREIGNORE = ".tracewireignore"


@dataclass(slots=True)
class WalkStats:
    files_seen: int = 0
    files_yielded: int = 0
    skipped_ignored: int = 0
    skipped_binary: int = 0
    skipped_large: int = 0
    skipped_symlink: int = 0
    skipped_unreadable: int = 0
    large_files: list[str] = field(default_factory=list)


@dataclass(frozen=True, slots=True)
class WalkedFile:
    path: Path
    rel: str  # POSIX-style, relative to scan root
    size: int


def looks_binary(path: Path) -> bool:
    """Heuristic: known binary extension, or a NUL byte in the first 8 KiB."""
    if path.suffix.lower() in BINARY_EXTENSIONS:
        return True
    with path.open("rb") as handle:
        chunk = handle.read(SNIFF_BYTES)
    if chunk.startswith((b"\xff\xfe", b"\xfe\xff")):
        return False  # UTF-16 text with BOM
    return b"\x00" in chunk


def _load_spec(path: Path) -> pathspec.GitIgnoreSpec | None:
    try:
        lines = path.read_text(encoding="utf-8", errors="replace").splitlines()
    except OSError:
        return None
    return pathspec.GitIgnoreSpec.from_lines(lines)


class Walker:
    """Iterates files under ``root``; inspect ``stats`` after iteration."""

    def __init__(
        self,
        root: Path,
        *,
        respect_gitignore: bool = True,
        max_file_size: int = DEFAULT_MAX_FILE_SIZE,
    ) -> None:
        self.root = root.resolve()
        self.respect_gitignore = respect_gitignore
        self.max_file_size = max_file_size
        self.stats = WalkStats()
        self._specs: dict[Path, pathspec.GitIgnoreSpec] = {}
        self._tracewire_spec = _load_spec(self.root / TRACEWIREIGNORE)

    def _rel(self, path: Path) -> str:
        return path.relative_to(self.root).as_posix()

    def _ignored(self, path: Path, is_dir: bool) -> bool:
        rel = self._rel(path) + ("/" if is_dir else "")
        if self._tracewire_spec is not None and self._tracewire_spec.match_file(rel):
            return True
        if not self.respect_gitignore:
            return False
        for base, spec in self._specs.items():
            if base == path or base not in path.parents:
                continue
            sub = path.relative_to(base).as_posix() + ("/" if is_dir else "")
            if spec.match_file(sub):
                return True
        return False

    def _register_gitignore(self, directory: Path) -> None:
        if not self.respect_gitignore:
            return
        candidate = directory / ".gitignore"
        if candidate.is_file():
            spec = _load_spec(candidate)
            if spec is not None:
                self._specs[directory] = spec

    def _prune_dirs(self, current: Path, dirnames: list[str]) -> None:
        keep: list[str] = []
        for name in sorted(dirnames):
            full = current / name
            if name in SKIP_DIRS or full.is_symlink() or self._ignored(full, is_dir=True):
                continue
            keep.append(name)
        dirnames[:] = keep

    def _accept(self, path: Path) -> WalkedFile | None:
        self.stats.files_seen += 1
        if path.is_symlink():
            self.stats.skipped_symlink += 1
            return None
        if self._ignored(path, is_dir=False):
            self.stats.skipped_ignored += 1
            return None
        try:
            size = path.stat().st_size
            if size > self.max_file_size:
                self.stats.skipped_large += 1
                self.stats.large_files.append(self._rel(path))
                return None
            if looks_binary(path):
                self.stats.skipped_binary += 1
                return None
        except OSError:
            self.stats.skipped_unreadable += 1
            return None
        self.stats.files_yielded += 1
        return WalkedFile(path=path, rel=self._rel(path), size=size)

    def __iter__(self) -> Iterator[WalkedFile]:
        if self.root.is_file():
            accepted = self._accept(self.root)
            if accepted is not None:
                yield WalkedFile(accepted.path, self.root.name, accepted.size)
            return
        for dirpath, dirnames, filenames in os.walk(self.root, followlinks=False):
            current = Path(dirpath)
            self._register_gitignore(current)
            self._prune_dirs(current, dirnames)
            for name in sorted(filenames):
                accepted = self._accept(current / name)
                if accepted is not None:
                    yield accepted
