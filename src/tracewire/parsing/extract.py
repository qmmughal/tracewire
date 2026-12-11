"""Extract imports, calls, comments, docstrings, and strings from source files."""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Literal

from tree_sitter import Node

from tracewire.core.source import SourceFile
from tracewire.parsing.languages import get_parser

SpanKind = Literal["comment", "docstring", "string"]


@dataclass(frozen=True, slots=True)
class ExtractedImport:
    module: str
    names: tuple[str, ...]
    line: int
    column: int


@dataclass(frozen=True, slots=True)
class ExtractedCall:
    callee: str
    args: tuple[str, ...]
    line: int
    column: int


@dataclass(frozen=True, slots=True)
class ExtractedSpan:
    kind: SpanKind
    text: str
    line: int
    column: int


@dataclass(frozen=True, slots=True)
class ParsedFile:
    language: str
    imports: tuple[ExtractedImport, ...]
    calls: tuple[ExtractedCall, ...]
    spans: tuple[ExtractedSpan, ...]
    fallback: bool = False


def _node_text(node: Node, raw: bytes) -> str:
    return raw[node.start_byte : node.end_byte].decode("utf-8", errors="replace")


def _pos(node: Node) -> tuple[int, int]:
    return (node.start_point.row + 1, node.start_point.column + 1)


def _unquote_python_string(node: Node, raw: bytes) -> str:
    parts = [_node_text(ch, raw) for ch in node.children if ch.type == "string_content"]
    if parts:
        return "".join(parts)
    text = _node_text(node, raw)
    stripped = re.sub(r"^[rRuUbBfF]{0,2}", "", text)
    for quote in ('"""', "'''", '"', "'"):
        if (
            stripped.startswith(quote)
            and stripped.endswith(quote)
            and len(stripped) >= 2 * len(quote)
        ):
            return stripped[len(quote) : -len(quote)]
    return text


def _unquote_js_string(node: Node, raw: bytes) -> str:
    parts = [_node_text(ch, raw) for ch in node.children if ch.type == "string_fragment"]
    if parts:
        return "".join(parts)
    text = _node_text(node, raw)
    if len(text) >= 2 and text[0] in {"'", '"', "`"} and text[-1] == text[0]:
        return text[1:-1]
    return text


def _unquote_cs_string(node: Node, raw: bytes) -> str:
    text = _node_text(node, raw)
    if node.type == "verbatim_string_literal":
        return (
            text[2:-1].replace('""', '"') if text.startswith('@"') and text.endswith('"') else text
        )
    tag_map = {
        "raw_string_literal": "raw_string_content",
        "interpolated_string_expression": "string_content",
        "string_literal": "string_literal_content",
    }
    child_type = tag_map.get(node.type)
    if child_type is not None:
        parts = [_node_text(ch, raw) for ch in node.children if ch.type == child_type]
        if parts:
            return "".join(parts)
    if len(text) >= 2 and text[0] == '"' and text[-1] == '"':
        return text[1:-1]
    return text


def _is_python_docstring(node: Node) -> bool:
    parent = node.parent
    if parent is None or parent.type != "expression_statement":
        return False
    grandparent = parent.parent
    if grandparent is None:
        return False
    if grandparent.type == "module":
        first_named = next((c for c in grandparent.children if c.is_named), None)
        return first_named is not None and first_named.id == parent.id
    if grandparent.type == "block":
        owner = grandparent.parent
        if owner is not None and owner.type in {"function_definition", "class_definition"}:
            first_named = next((c for c in grandparent.children if c.is_named), None)
            return first_named is not None and first_named.id == parent.id
    return False


def _py_import_name(node: Node, raw: bytes) -> str:
    if node.type == "aliased_import":
        inner = node.child_by_field_name("name")
        if inner is not None:
            return _node_text(inner, raw)
    return _node_text(node, raw)


def _py_string_args(call_node: Node, raw: bytes) -> tuple[str, ...]:
    arg_list = call_node.child_by_field_name("arguments")
    if arg_list is None:
        return ()
    out: list[str] = []
    for child in arg_list.children:
        if child.type == "string":
            out.append(_unquote_python_string(child, raw))
        elif child.type == "keyword_argument":
            val = child.child_by_field_name("value")
            if val is not None and val.type == "string":
                out.append(_unquote_python_string(val, raw))
    return tuple(out)


def _walk_python(
    node: Node,
    raw: bytes,
    imports: list[ExtractedImport],
    calls: list[ExtractedCall],
    spans: list[ExtractedSpan],
) -> None:
    ntype = node.type
    line, col = _pos(node)
    if ntype == "import_statement":
        for ch in node.children:
            if ch.type in {"dotted_name", "aliased_import"}:
                imports.append(ExtractedImport(_py_import_name(ch, raw), (), line, col))
    elif ntype == "import_from_statement":
        mod_node = node.child_by_field_name("module_name")
        module = _node_text(mod_node, raw) if mod_node is not None else ""
        mod_id = mod_node.id if mod_node is not None else -1
        names = tuple(
            _py_import_name(ch, raw)
            for ch in node.children
            if ch.is_named and ch.id != mod_id and ch.type in {"dotted_name", "aliased_import"}
        )
        if module:
            imports.append(ExtractedImport(module, names, line, col))
    elif ntype == "call":
        fn = node.child_by_field_name("function")
        if fn is not None:
            calls.append(ExtractedCall(_node_text(fn, raw), _py_string_args(node, raw), line, col))
    elif ntype == "comment":
        spans.append(ExtractedSpan("comment", _node_text(node, raw), line, col))
    elif ntype == "string":
        kind: SpanKind = "docstring" if _is_python_docstring(node) else "string"
        spans.append(ExtractedSpan(kind, _unquote_python_string(node, raw), line, col))
        return  # child nodes are string quotes/content already captured
    for ch in node.children:
        _walk_python(ch, raw, imports, calls, spans)


def _cs_string_args(arg_list: Node | None, raw: bytes) -> tuple[str, ...]:
    if arg_list is None:
        return ()
    out: list[str] = []
    for arg in arg_list.children:
        if arg.type != "argument":
            continue
        for ch in arg.children:
            if ch.type in {
                "string_literal",
                "verbatim_string_literal",
                "interpolated_string_expression",
                "raw_string_literal",
            }:
                out.append(_unquote_cs_string(ch, raw))
    return tuple(out)


def _cs_call(node: Node, raw: bytes, fn_types: tuple[str, ...]) -> ExtractedCall | None:
    fn = node.child_by_field_name("function") or node.child_by_field_name("type")
    if fn is None:
        fn = next((c for c in node.children if c.type in fn_types), None)
    if fn is None:
        return None
    arg_list = node.child_by_field_name("arguments") or next(
        (c for c in node.children if c.type == "argument_list"), None
    )
    line, col = _pos(node)
    return ExtractedCall(_node_text(fn, raw), _cs_string_args(arg_list, raw), line, col)


_CS_STRING_TYPES = frozenset(
    {
        "string_literal",
        "verbatim_string_literal",
        "interpolated_string_expression",
        "raw_string_literal",
    }
)


def _walk_csharp(
    node: Node,
    raw: bytes,
    imports: list[ExtractedImport],
    calls: list[ExtractedCall],
    spans: list[ExtractedSpan],
) -> None:
    ntype = node.type
    line, col = _pos(node)
    if ntype == "using_directive":
        target = next(
            (c for c in node.children if c.type in {"qualified_name", "identifier"}), None
        )
        if target is not None:
            imports.append(ExtractedImport(_node_text(target, raw), (), line, col))
    elif ntype == "invocation_expression":
        if (call := _cs_call(node, raw, ("member_access_expression", "identifier"))) is not None:
            calls.append(call)
    elif ntype == "object_creation_expression":
        if (call := _cs_call(node, raw, ("identifier", "qualified_name"))) is not None:
            calls.append(call)
    elif ntype == "comment":
        spans.append(ExtractedSpan("comment", _node_text(node, raw), line, col))
    elif ntype in _CS_STRING_TYPES:
        spans.append(ExtractedSpan("string", _unquote_cs_string(node, raw), line, col))
        if ntype != "interpolated_string_expression":
            return
    for ch in node.children:
        _walk_csharp(ch, raw, imports, calls, spans)


def _collect_js_string_args(arg_list: Node | None, raw: bytes) -> tuple[str, ...]:
    if arg_list is None:
        return ()
    out: list[str] = []
    for ch in arg_list.children:
        if ch.type in {"string", "template_string"}:
            out.append(_unquote_js_string(ch, raw))
        elif ch.type == "object":
            for pair in ch.children:
                if pair.type == "pair":
                    val = pair.child_by_field_name("value")
                    if val is not None and val.type in {"string", "template_string"}:
                        out.append(_unquote_js_string(val, raw))
    return tuple(out)


def _collect_js_import_names(clause: Node | None, raw: bytes) -> tuple[str, ...]:
    if clause is None:
        return ()
    names: list[str] = []

    def gather(n: Node) -> None:
        if n.type == "identifier":
            names.append(_node_text(n, raw))
            return
        for ch in n.children:
            gather(ch)

    gather(clause)
    return tuple(names)


def _walk_js(
    node: Node,
    raw: bytes,
    imports: list[ExtractedImport],
    calls: list[ExtractedCall],
    spans: list[ExtractedSpan],
) -> None:
    ntype = node.type
    line, col = _pos(node)
    if ntype == "import_statement":
        src = node.child_by_field_name("source")
        clause = next((c for c in node.children if c.type == "import_clause"), None)
        if src is not None:
            imports.append(
                ExtractedImport(
                    _unquote_js_string(src, raw),
                    _collect_js_import_names(clause, raw),
                    line,
                    col,
                )
            )
    elif ntype == "call_expression":
        fn = node.child_by_field_name("function")
        args_node = node.child_by_field_name("arguments")
        if fn is not None:
            callee = _node_text(fn, raw)
            s_args = _collect_js_string_args(args_node, raw)
            calls.append(ExtractedCall(callee, s_args, line, col))
            if callee == "require" and s_args:
                imports.append(ExtractedImport(s_args[0], (), line, col))
    elif ntype == "new_expression":
        ctor = node.child_by_field_name("constructor")
        args_node = node.child_by_field_name("arguments")
        if ctor is not None:
            calls.append(
                ExtractedCall(
                    _node_text(ctor, raw), _collect_js_string_args(args_node, raw), line, col
                )
            )
    elif ntype == "comment":
        spans.append(ExtractedSpan("comment", _node_text(node, raw), line, col))
    elif ntype in {"string", "template_string"}:
        spans.append(ExtractedSpan("string", _unquote_js_string(node, raw), line, col))
        if ntype == "string":
            return
    for ch in node.children:
        _walk_js(ch, raw, imports, calls, spans)


_FB_PY_IMPORT_RE = re.compile(
    r"^\s*(?:from\s+([A-Za-z0-9_.]+)\s+import\s+([^\n#]+)|import\s+([A-Za-z0-9_.,\s]+))",
    re.MULTILINE,
)
_FB_JS_IMPORT_RE = re.compile(
    r"""(?:import\s+[^;'"\n]*?from\s+['"]([^'"]+)['"]|require\(\s*['"]([^'"]+)['"]\s*\))"""
)
_FB_CS_USING_RE = re.compile(r"^\s*using\s+([A-Za-z0-9_.]+)\s*;", re.MULTILINE)
_FB_CALL_RE = re.compile(r"\b([A-Za-z_][A-Za-z0-9_.]*)\s*\(")
_FB_COMMENT_RE = re.compile(r"(?:#[^\n]*|//[^\n]*|/\*[\s\S]*?\*/)")
_FB_STRING_RE = re.compile(r'("""[\s\S]*?"""|\'\'\'[\s\S]*?\'\'\'|"[^"\n]*"|\'[^\'\n]*\'|`[^`]*`)')


def _fallback_extract(source: SourceFile, language: str) -> ParsedFile:
    text = source.text
    imports: list[ExtractedImport] = []
    if language == "python":
        for m in _FB_PY_IMPORT_RE.finditer(text):
            line = source.line_of_offset(m.start())
            if m.group(1):
                names = tuple(p.strip().split()[0] for p in m.group(2).split(",") if p.strip())
                imports.append(ExtractedImport(m.group(1), names, line, 1))
            elif m.group(3):
                for mod in m.group(3).split(","):
                    name = mod.strip().split()[0] if mod.strip() else ""
                    if name:
                        imports.append(ExtractedImport(name, (), line, 1))
    elif language == "c_sharp":
        for m in _FB_CS_USING_RE.finditer(text):
            imports.append(ExtractedImport(m.group(1), (), source.line_of_offset(m.start()), 1))
    else:
        for m in _FB_JS_IMPORT_RE.finditer(text):
            mod = m.group(1) or m.group(2)
            if mod:
                imports.append(ExtractedImport(mod, (), source.line_of_offset(m.start()), 1))

    calls = [
        ExtractedCall(m.group(1), (), source.line_of_offset(m.start()), 1)
        for m in _FB_CALL_RE.finditer(text)
    ]
    spans: list[ExtractedSpan] = [
        ExtractedSpan("comment", m.group(0), source.line_of_offset(m.start()), 1)
        for m in _FB_COMMENT_RE.finditer(text)
    ]
    for m in _FB_STRING_RE.finditer(text):
        raw_str = m.group(0)
        unquoted = raw_str[3:-3] if raw_str[:3] in {'"""', "'''"} else raw_str[1:-1]
        spans.append(ExtractedSpan("string", unquoted, source.line_of_offset(m.start()), 1))
    return ParsedFile(language, tuple(imports), tuple(calls), tuple(spans), fallback=True)


def extract_file(source: SourceFile) -> ParsedFile | None:
    """Parse ``source`` with tree-sitter, falling back to regex if parsing fails."""
    lang = source.language
    if lang is None:
        return None
    parser = get_parser(lang)
    if parser is None:
        return _fallback_extract(source, lang)
    try:
        raw = source.raw
        tree = parser.parse(raw)
    except Exception:
        return _fallback_extract(source, lang)

    imports: list[ExtractedImport] = []
    calls: list[ExtractedCall] = []
    spans: list[ExtractedSpan] = []
    if lang == "python":
        _walk_python(tree.root_node, raw, imports, calls, spans)
    elif lang == "c_sharp":
        _walk_csharp(tree.root_node, raw, imports, calls, spans)
    else:
        _walk_js(tree.root_node, raw, imports, calls, spans)
    return ParsedFile(lang, tuple(imports), tuple(calls), tuple(spans), fallback=False)
