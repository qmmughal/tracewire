"""Lazy tree-sitter grammar loading with safe fallback when unavailable."""

from __future__ import annotations

from collections.abc import Callable
from functools import lru_cache
from typing import Any

from tree_sitter import Language, Parser


def _load_language_ptr(language_name: str) -> Any:
    loaders: dict[str, Callable[[], Any]] = {}
    if language_name == "python":
        import tree_sitter_python  # noqa: PLC0415

        loaders["python"] = tree_sitter_python.language
    elif language_name == "c_sharp":
        import tree_sitter_c_sharp  # noqa: PLC0415

        loaders["c_sharp"] = tree_sitter_c_sharp.language
    elif language_name == "javascript":
        import tree_sitter_javascript  # noqa: PLC0415

        loaders["javascript"] = tree_sitter_javascript.language
    elif language_name == "typescript":
        import tree_sitter_typescript  # noqa: PLC0415

        loaders["typescript"] = tree_sitter_typescript.language_typescript
    elif language_name == "tsx":
        import tree_sitter_typescript  # noqa: PLC0415

        loaders["tsx"] = tree_sitter_typescript.language_tsx
    loader = loaders.get(language_name)
    return loader() if loader is not None else None


@lru_cache(maxsize=8)
def get_language(language_name: str) -> Language | None:
    """Return a cached tree-sitter Language, or None if loading fails."""
    try:
        ptr = _load_language_ptr(language_name)
        if ptr is None:
            return None
        return Language(ptr)
    except Exception:
        return None


def get_parser(language_name: str) -> Parser | None:
    """Return a fresh Parser for ``language_name``, or None if unavailable."""
    lang = get_language(language_name)
    if lang is None:
        return None
    try:
        return Parser(lang)
    except Exception:
        return None
