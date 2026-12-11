"""ai_inventory: build an AI-BOM across code (tree-sitter), manifests, and MCP configs."""

from __future__ import annotations

import json
import re
from collections.abc import Iterator, Mapping, Sequence
from dataclasses import dataclass
from fnmatch import fnmatchcase

import pathspec

from tracewire.core.finding import Finding, Severity
from tracewire.core.redact import truncate
from tracewire.core.rules import Rule
from tracewire.core.source import SourceFile
from tracewire.parsing.extract import ExtractedCall, ExtractedImport, ParsedFile, extract_file
from tracewire.scanners import mcp_config
from tracewire.scanners.base import Scanner, make_finding
from tracewire.scanners.manifests import Dependency, is_manifest, parse_manifest

NAME = "ai_inventory"


def _norm_pypi(name: str) -> str:
    return re.sub(r"[-_.]+", "-", name).lower()


def _match_import(module: str, patterns: tuple[str, ...]) -> bool:
    for pat in patterns:
        if "*" in pat:
            if fnmatchcase(module, pat):
                return True
        elif module == pat or module.startswith((pat + ".", pat + "/")):
            return True
    return False


def _match_callee(callee: str, patterns: tuple[str, ...]) -> bool:
    tail = callee.rsplit(".", 1)[-1]
    for pat in patterns:
        if callee == pat or callee.endswith("." + pat):
            return True
        if "." not in pat and tail == pat:
            return True
    return False


def _match_package(dep: Dependency, patterns: tuple[tuple[str, str], ...]) -> bool:
    for eco, pat in patterns:
        if eco != dep.ecosystem:
            continue
        if eco == "pypi":
            if fnmatchcase(_norm_pypi(dep.name), _norm_pypi(pat)):
                return True
        elif fnmatchcase(dep.name.lower(), pat.lower()):
            return True
    return False


@dataclass(frozen=True, slots=True)
class _ConditionalCall:
    callee: str
    arg_contains: str


@dataclass(frozen=True, slots=True)
class _ProviderSpec:
    rule: Rule
    provider: str
    imports: tuple[str, ...]
    import_names: Mapping[str, frozenset[str]]
    packages: tuple[tuple[str, str], ...]
    clients: tuple[str, ...]
    conditional_clients: tuple[str, ...]
    conditional_calls: tuple[_ConditionalCall, ...]
    model_patterns: tuple[re.Pattern[str], ...]
    model_requires_signal: bool
    endpoint_patterns: tuple[re.Pattern[str], ...]
    mcp_spec: pathspec.GitIgnoreSpec | None

    @classmethod
    def from_rule(cls, rule: Rule) -> _ProviderSpec:
        data = rule.data
        raw_pkgs = [str(p) for p in data.get("packages", [])]
        pkgs: list[tuple[str, str]] = []
        for entry in raw_pkgs:
            if ":" in entry:
                eco, pat = entry.split(":", 1)
                pkgs.append((eco.lower(), pat))
        raw_inames = data.get("import_names", {})
        inames: dict[str, frozenset[str]] = {}
        if isinstance(raw_inames, Mapping):
            for mod, names in raw_inames.items():
                if isinstance(names, list):
                    inames[str(mod)] = frozenset(str(n) for n in names)
        cond_calls: list[_ConditionalCall] = []
        for item in data.get("conditional_calls", []):
            if isinstance(item, Mapping):
                cond_calls.append(
                    _ConditionalCall(
                        callee=str(item.get("callee", "")),
                        arg_contains=str(item.get("arg_contains", "")).lower(),
                    )
                )
        mcp_globs = [str(g) for g in data.get("mcp_configs", [])]
        return cls(
            rule=rule,
            provider=str(data.get("provider", rule.id.lower())),
            imports=tuple(str(i) for i in data.get("imports", [])),
            import_names=inames,
            packages=tuple(pkgs),
            clients=tuple(str(c) for c in data.get("clients", [])),
            conditional_clients=tuple(str(c) for c in data.get("conditional_clients", [])),
            conditional_calls=tuple(cond_calls),
            model_patterns=tuple(re.compile(str(p)) for p in data.get("model_patterns", [])),
            model_requires_signal=bool(data.get("model_requires_signal", False)),
            endpoint_patterns=tuple(re.compile(str(p)) for p in data.get("endpoint_patterns", [])),
            mcp_spec=pathspec.GitIgnoreSpec.from_lines(mcp_globs) if mcp_globs else None,
        )

    def matches_mcp_file(self, rel: str) -> bool:
        return self.mcp_spec is not None and self.mcp_spec.match_file(rel)


def _match_import_rule(spec: _ProviderSpec, imp: ExtractedImport) -> str | None:
    if _match_import(imp.module, spec.imports):
        return imp.module
    expected = spec.import_names.get(imp.module)
    if expected and (hits := expected.intersection(imp.names)):
        return f"{imp.module}.{sorted(hits)[0]}"
    return None


def _match_call_rule(
    spec: _ProviderSpec, call: ExtractedCall, has_import_signal: bool
) -> str | None:
    if _match_callee(call.callee, spec.clients):
        return call.callee
    if has_import_signal and _match_callee(call.callee, spec.conditional_clients):
        return call.callee
    for cond in spec.conditional_calls:
        if _match_callee(call.callee, (cond.callee,)) and any(
            cond.arg_contains in arg.lower() for arg in call.args
        ):
            return f"{call.callee}({cond.arg_contains})"
    return None


class AIInventoryScanner:
    name = NAME

    def __init__(self, rules: Sequence[Rule]) -> None:
        self.rules = tuple(rules)
        self.specs = tuple(_ProviderSpec.from_rule(r) for r in self.rules)

    def applies_to(self, source: SourceFile) -> bool:
        if source.language is not None or is_manifest(source):
            return True
        return any(spec.matches_mcp_file(source.rel) for spec in self.specs)

    def scan(self, source: SourceFile) -> Iterator[Finding]:
        seen: set[tuple[str, int, str, str]] = set()
        if is_manifest(source):
            yield from self._scan_manifest(source, seen)
        if any(spec.matches_mcp_file(source.rel) for spec in self.specs):
            yield from self._scan_mcp(source, seen)
        if source.language is not None:
            parsed = extract_file(source)
            if parsed is not None:
                yield from self._scan_code(source, parsed, seen)

    def _emit(
        self,
        seen: set[tuple[str, int, str, str]],
        spec: _ProviderSpec,
        source: SourceFile,
        *,
        line: int,
        kind: str,
        key: str,
        snippet: str,
        column: int | None = None,
        confidence: float | None = None,
        description: str | None = None,
        extra: dict[str, str] | None = None,
    ) -> Finding | None:
        dedup = (spec.rule.id, line, kind, key)
        if dedup in seen:
            return None
        seen.add(dedup)
        props: dict[str, str] = {"provider": spec.provider, "kind": kind}
        if extra:
            props.update(extra)
        tagged = f"{kind}={key} | {snippet.strip()}" if snippet.strip() else f"{kind}={key}"
        return make_finding(
            spec.rule,
            source,
            line,
            tagged,
            column=column,
            confidence=confidence,
            severity=Severity.INFO,
            description=description,
            properties=props,
        )

    def _scan_manifest(
        self, source: SourceFile, seen: set[tuple[str, int, str, str]]
    ) -> Iterator[Finding]:
        for dep in parse_manifest(source):
            for spec in self.specs:
                if not _match_package(dep, spec.packages):
                    continue
                extra = {"ecosystem": dep.ecosystem, "package": dep.name}
                if dep.version:
                    extra["version"] = dep.version
                finding = self._emit(
                    seen,
                    spec,
                    source,
                    line=dep.line,
                    kind="manifest",
                    key=f"{dep.ecosystem}:{dep.name}",
                    snippet=source.line_at(dep.line) or f"{dep.name} {dep.version}".strip(),
                    description=(
                        f"AI dependency {dep.name} ({dep.ecosystem}) declared in {source.name}."
                    ),
                    extra=extra,
                )
                if finding is not None:
                    yield finding

    def _locate_server(self, source: SourceFile, server: str) -> int:
        offset = source.text.find(json.dumps(server))
        return source.line_of_offset(max(offset, 0))

    def _scan_mcp(
        self, source: SourceFile, seen: set[tuple[str, int, str, str]]
    ) -> Iterator[Finding]:
        doc = mcp_config.loads_lenient(source.text)
        servers = mcp_config.parse_servers(doc)
        if not servers:
            return
        for spec in self.specs:
            if not spec.matches_mcp_file(source.rel):
                continue
            for server in servers:
                line = self._locate_server(source, server.name)
                extra: dict[str, str] = {"mcp_server": server.name}
                if server.command:
                    cmd = " ".join([server.command, *server.args]).strip()
                    extra["command"] = truncate(cmd, 160)
                if server.url:
                    extra["endpoint"] = truncate(server.url, 160)
                finding = self._emit(
                    seen,
                    spec,
                    source,
                    line=line,
                    kind="mcp_server",
                    key=server.name,
                    snippet=source.line_at(line) or server.name,
                    description=f"MCP server '{server.name}' configured in {source.name}.",
                    extra=extra,
                )
                if finding is not None:
                    yield finding

    def _scan_code(
        self, source: SourceFile, parsed: ParsedFile, seen: set[tuple[str, int, str, str]]
    ) -> Iterator[Finding]:
        import_signals: set[str] = set()
        all_signals: set[str] = set()
        parser_props: dict[str, str] = {"parser": "regex-fallback"} if parsed.fallback else {}

        for imp in parsed.imports:
            for spec in self.specs:
                matched = _match_import_rule(spec, imp)
                if matched is None:
                    continue
                import_signals.add(spec.provider)
                all_signals.add(spec.provider)
                conf = spec.rule.confidence * 0.8 if parsed.fallback else spec.rule.confidence
                finding = self._emit(
                    seen,
                    spec,
                    source,
                    line=imp.line,
                    kind="import",
                    key=matched,
                    snippet=source.line_at(imp.line),
                    column=imp.column,
                    confidence=conf,
                    description=f"Imported {spec.provider} SDK ({matched}).",
                    extra={"symbol": matched, **parser_props},
                )
                if finding is not None:
                    yield finding

        for call in parsed.calls:
            for spec in self.specs:
                matched_call = _match_call_rule(spec, call, spec.provider in import_signals)
                if matched_call is None:
                    continue
                all_signals.add(spec.provider)
                conf = spec.rule.confidence * 0.8 if parsed.fallback else spec.rule.confidence
                finding = self._emit(
                    seen,
                    spec,
                    source,
                    line=call.line,
                    kind="client",
                    key=matched_call,
                    snippet=source.line_at(call.line),
                    column=call.column,
                    confidence=conf,
                    description=f"Instantiated or invoked {spec.provider} client ({matched_call}).",
                    extra={"symbol": matched_call, **parser_props},
                )
                if finding is not None:
                    yield finding

        yield from self._scan_code_strings(source, parsed, all_signals, parser_props, seen)

    def _scan_code_strings(
        self,
        source: SourceFile,
        parsed: ParsedFile,
        signals: set[str],
        parser_props: dict[str, str],
        seen: set[tuple[str, int, str, str]],
    ) -> Iterator[Finding]:
        for span in parsed.spans:
            if span.kind != "string":
                continue
            for spec in self.specs:
                for pat in spec.endpoint_patterns:
                    for m in pat.finditer(span.text):
                        line = span.line + span.text.count("\n", 0, m.start())
                        ep = m.group(0)
                        finding = self._emit(
                            seen,
                            spec,
                            source,
                            line=line,
                            kind="endpoint",
                            key=ep,
                            snippet=source.line_at(line) or ep,
                            description=f"Referenced {spec.provider} endpoint {ep}.",
                            extra={"endpoint": truncate(ep, 160), **parser_props},
                        )
                        if finding is not None:
                            yield finding
                for pat in spec.model_patterns:
                    for m in pat.finditer(span.text):
                        model = m.group(0)
                        if (
                            spec.model_requires_signal
                            and spec.provider not in signals
                            and ":" not in model
                        ):
                            continue
                        line = span.line + span.text.count("\n", 0, m.start())
                        conf = spec.rule.confidence * (0.8 if parsed.fallback else 1.0)
                        finding = self._emit(
                            seen,
                            spec,
                            source,
                            line=line,
                            kind="model",
                            key=model,
                            snippet=source.line_at(line) or model,
                            confidence=conf,
                            description=f"Referenced {spec.provider} model '{model}'.",
                            extra={"model": model, **parser_props},
                        )
                        if finding is not None:
                            yield finding


def factory(rules: Sequence[Rule]) -> Scanner:
    return AIInventoryScanner(rules)
