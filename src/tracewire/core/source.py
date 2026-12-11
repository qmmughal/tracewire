"""Lazily-loaded view of a single file, shared by every scanner for that file."""

from __future__ import annotations

from functools import cached_property
from pathlib import Path, PurePosixPath

LANGUAGE_BY_EXT: dict[str, str] = {
    ".py": "python",
    ".pyi": "python",
    ".cs": "c_sharp",
    ".js": "javascript",
    ".mjs": "javascript",
    ".cjs": "javascript",
    ".jsx": "javascript",
    ".ts": "typescript",
    ".mts": "typescript",
    ".cts": "typescript",
    ".tsx": "tsx",
}

DOC_EXTENSIONS = frozenset({".md", ".mdx", ".markdown", ".rst", ".txt", ".adoc"})
DOC_NAMES = frozenset({".cursorrules", ".windsurfrules", ".clinerules"})


class SourceFile:
    """A text file under scan. Content is read once, on first access, then cached."""

    def __init__(self, path: Path, rel: str, size: int = 0) -> None:
        self.path = path
        self.rel = rel
        self.size = size

    @property
    def name(self) -> str:
        return PurePosixPath(self.rel).name

    @property
    def suffix(self) -> str:
        return PurePosixPath(self.rel).suffix.lower()

    @property
    def language(self) -> str | None:
        return LANGUAGE_BY_EXT.get(self.suffix)

    @property
    def is_document(self) -> bool:
        return self.suffix in DOC_EXTENSIONS or self.name in DOC_NAMES

    @cached_property
    def raw(self) -> bytes:
        return self.path.read_bytes()

    @cached_property
    def text(self) -> str:
        data = self.raw
        if data.startswith((b"\xff\xfe", b"\xfe\xff")):
            return data.decode("utf-16", errors="replace")
        return data.decode("utf-8", errors="replace")

    @cached_property
    def lines(self) -> tuple[str, ...]:
        """Lines split on ``\\n`` only, so numbering matches editors and git."""
        return tuple(line.removesuffix("\r") for line in self.text.split("\n"))

    def line_at(self, line_no: int) -> str:
        if 1 <= line_no <= len(self.lines):
            return self.lines[line_no - 1]
        return ""

    def line_of_offset(self, offset: int) -> int:
        """1-based line number of a character offset into :attr:`text`."""
        return self.text.count("\n", 0, offset) + 1

    @classmethod
    def from_text(cls, rel: str, text: str) -> SourceFile:
        """Build an in-memory source (used by tests and stdin-style callers)."""
        src = cls(Path(rel), rel, len(text))
        src.__dict__["raw"] = text.encode("utf-8")
        src.__dict__["text"] = text
        return src
