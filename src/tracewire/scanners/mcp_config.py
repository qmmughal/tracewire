"""Structural analysis of MCP server configuration files (pure functions, no I/O).

Supports the common layouts:
  {"mcpServers": {...}}          Claude Desktop, Cursor, Cline, Windsurf, Gemini CLI
  {"servers": {...}}             VS Code .vscode/mcp.json
  {"mcp": {"servers": {...}}}    VS Code settings-style
"""

from __future__ import annotations

import json
import re
from collections.abc import Iterator, Mapping
from dataclasses import dataclass, field
from pathlib import PurePosixPath, PureWindowsPath
from typing import Any
from urllib.parse import urlsplit

LOOPBACK_HOSTS = frozenset({"localhost", "127.0.0.1", "::1", "0.0.0.0", "host.docker.internal"})  # noqa: S104
SHELLS = frozenset({"bash", "sh", "zsh", "dash", "cmd", "powershell", "pwsh"})
SHELL_FLAGS = frozenset({"-c", "/c", "/k", "-command", "-encodedcommand", "-e", "-enc"})
RUNNERS = frozenset({"npx", "bunx", "uvx", "pipx", "pnpx"})
_URL_RE = re.compile(r"\bhttps?://[^\s\"'<>]+", re.IGNORECASE)
_IP_RE = re.compile(r"^\d{1,3}(\.\d{1,3}){3}$")


@dataclass(frozen=True, slots=True)
class McpServer:
    name: str
    command: str = ""
    args: tuple[str, ...] = ()
    url: str = ""
    env_keys: tuple[str, ...] = ()
    raw: Mapping[str, Any] = field(default_factory=dict)


@dataclass(frozen=True, slots=True)
class McpIssue:
    check: str
    server: str
    needle: str  # text used to locate the line in the file
    detail: str


def _strip_jsonc(text: str) -> str:
    """Remove // and /* */ comments outside of strings, and trailing commas."""
    out: list[str] = []
    i, n, in_str = 0, len(text), False
    while i < n:
        ch = text[i]
        if in_str:
            out.append(ch)
            if ch == "\\" and i + 1 < n:
                out.append(text[i + 1])
                i += 1
            elif ch == '"':
                in_str = False
        elif ch == '"':
            in_str = True
            out.append(ch)
        elif text.startswith("//", i):
            while i < n and text[i] != "\n":
                i += 1
            continue
        elif text.startswith("/*", i):
            end = text.find("*/", i + 2)
            i = n if end == -1 else end + 2
            continue
        else:
            out.append(ch)
        i += 1
    return re.sub(r",(\s*[}\]])", r"\1", "".join(out))


def loads_lenient(text: str) -> Any:
    """Parse JSON or JSONC. Returns None when the content is not valid either way."""
    for candidate in (text, _strip_jsonc(text)):
        try:
            return json.loads(candidate)
        except ValueError:
            continue
    return None


def _server_table(doc: Any) -> Mapping[str, Any]:
    if not isinstance(doc, Mapping):
        return {}
    for key in ("mcpServers", "servers"):
        table = doc.get(key)
        if isinstance(table, Mapping):
            return table
    nested = doc.get("mcp")
    if isinstance(nested, Mapping) and isinstance(nested.get("servers"), Mapping):
        return nested["servers"]  # type: ignore[no-any-return]
    return {}


def _strs(value: Any) -> tuple[str, ...]:
    if isinstance(value, list):
        return tuple(str(v) for v in value if isinstance(v, str | int | float))
    return ()


def parse_servers(doc: Any) -> list[McpServer]:
    servers: list[McpServer] = []
    for name, cfg in _server_table(doc).items():
        if not isinstance(cfg, Mapping):
            continue
        env = cfg.get("env")
        servers.append(
            McpServer(
                name=str(name),
                command=str(cfg.get("command", "")),
                args=_strs(cfg.get("args")),
                url=str(cfg.get("url", cfg.get("serverUrl", ""))),
                env_keys=tuple(str(k) for k in env) if isinstance(env, Mapping) else (),
                raw=cfg,
            )
        )
    return servers


def _basename(command: str) -> str:
    name = PureWindowsPath(command).name if "\\" in command else PurePosixPath(command).name
    return name.lower().removesuffix(".exe").removesuffix(".cmd")


def _insecure_urls(server: McpServer) -> Iterator[McpIssue]:
    candidates = [server.url] if server.url else []
    candidates += [m.group(0) for arg in server.args for m in _URL_RE.finditer(arg)]
    for url in candidates:
        parts = urlsplit(url)
        host = (parts.hostname or "").lower()
        if parts.scheme.lower() != "http" or host in LOOPBACK_HOSTS:
            continue
        kind = "raw IP address" if _IP_RE.match(host) else "hostname"
        yield McpIssue("insecure_url", server.name, url, f"plain HTTP to {kind} {host}")


def _package_arg(args: tuple[str, ...]) -> str | None:
    skip_next = False
    for arg in args:
        if skip_next:
            skip_next = False
            continue
        if arg in {"--package", "-p", "--from"}:
            skip_next = True
            continue
        if arg in {"run", "dlx"} or arg.startswith("-"):
            continue
        return arg
    return None


def is_pinned(package: str) -> bool:
    if "==" in package:
        return True
    at = package.rfind("@")
    if at <= 0:  # no '@', or only a scope prefix such as "@scope/pkg"
        return False
    version = package[at + 1 :]
    return bool(version) and version.lower() not in {"latest", "next", "*"}


def _unpinned(server: McpServer) -> Iterator[McpIssue]:
    runner = _basename(server.command)
    if runner not in RUNNERS:
        return
    package = _package_arg(server.args)
    if package and not is_pinned(package):
        yield McpIssue("unpinned_package", server.name, package, f"{runner} runs {package!r}")


def _shell(server: McpServer) -> Iterator[McpIssue]:
    if _basename(server.command) not in SHELLS:
        return
    for i, arg in enumerate(server.args):
        if arg.lower() in SHELL_FLAGS and i + 1 < len(server.args):
            script = server.args[i + 1]
            yield McpIssue("shell_command", server.name, script, f"{server.command} -c {script}")
            return


CHECKS = {"insecure_url": _insecure_urls, "unpinned_package": _unpinned, "shell_command": _shell}


def analyze(doc: Any, checks: frozenset[str]) -> Iterator[McpIssue]:
    for server in parse_servers(doc):
        for check in sorted(checks & CHECKS.keys()):
            yield from CHECKS[check](server)
