"""Redaction and safe-rendering helpers.

Every snippet that leaves a scanner goes through :func:`safe_snippet`, so reports can
never carry raw invisible payloads, and secrets are redacted before a Finding exists.
"""

from __future__ import annotations

import unicodedata

MAX_SNIPPET = 200
REDACTED = "...[REDACTED]"


def is_invisible(char: str) -> bool:
    """True for format/control characters that render invisibly or reorder text."""
    if char in "\t":
        return False
    category = unicodedata.category(char)
    return category in {"Cf", "Cc", "Co", "Cn", "Zl", "Zp"}


def escape_invisible(text: str) -> str:
    """Replace invisible characters with a visible ``<U+XXXX>`` marker."""
    if text.isascii() and text.isprintable():
        return text
    return "".join(f"<U+{ord(c):04X}>" if is_invisible(c) else c for c in text)


def truncate(text: str, limit: int = MAX_SNIPPET) -> str:
    if len(text) <= limit:
        return text
    return text[: limit - 3] + "..."


def safe_snippet(text: str, limit: int = MAX_SNIPPET) -> str:
    """Escape invisible characters, collapse surrounding whitespace, and bound length."""
    return truncate(escape_invisible(text.strip()), limit)


def redact_secret(secret: str, keep: int = 6) -> str:
    """Return a short, non-reversible prefix of ``secret``.

    Never reveals more than a third of the secret, regardless of ``keep``.
    """
    visible = max(0, min(keep, len(secret) // 3))
    return secret[:visible] + REDACTED


def redact_in_line(line: str, secret: str, keep: int = 6) -> str:
    """Replace every occurrence of ``secret`` inside ``line`` with its redacted form."""
    if not secret:
        return line
    return line.replace(secret, redact_secret(secret, keep))
