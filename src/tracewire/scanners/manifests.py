"""Package manifest parsers (PyPI, npm, NuGet) with 1-based line lookup."""

from __future__ import annotations

import json
import re
import tomllib
import xml.etree.ElementTree as ET
from collections.abc import Mapping
from dataclasses import dataclass
from typing import Any

from tracewire.core.source import SourceFile

_REQ_LINE_RE = re.compile(r"^\s*([A-Za-z0-9][A-Za-z0-9._-]*)(?:\[[^\]]*\])?\s*(.*)$")
_PEP508_RE = re.compile(r"^\s*([A-Za-z0-9][A-Za-z0-9._-]*)(?:\[[^\]]*\])?\s*(.*)$")


@dataclass(frozen=True, slots=True)
class Dependency:
    name: str
    version: str
    line: int
    ecosystem: str  # "pypi" | "npm" | "nuget"


def is_manifest(source: SourceFile) -> bool:
    name = source.name.lower()
    if name in {"pyproject.toml", "package.json", "packages.config"}:
        return True
    if name.endswith(".csproj"):
        return True
    return name.startswith("requirements") and name.endswith(".txt")


def _find_line(source: SourceFile, needle: str, start_at: int = 1) -> int:
    lower = needle.lower()
    for line_no in range(start_at, len(source.lines) + 1):
        if lower in source.line_at(line_no).lower():
            return line_no
    return 1


def _parse_requirements(source: SourceFile) -> list[Dependency]:
    deps: list[Dependency] = []
    for line_no, raw_line in enumerate(source.lines, start=1):
        line = raw_line.split("#", 1)[0].strip()
        if not line or line.startswith(("-", "http://", "https://", "git+", ".")):
            continue
        req = line.split(";", 1)[0].strip()
        match = _REQ_LINE_RE.match(req)
        if match is None:
            continue
        name = match.group(1)
        version = match.group(2).strip()
        deps.append(Dependency(name=name, version=version, line=line_no, ecosystem="pypi"))
    return deps


def _parse_pep508_item(spec: str, source: SourceFile) -> Dependency | None:
    req = spec.split(";", 1)[0].strip()
    match = _PEP508_RE.match(req)
    if match is None:
        return None
    name = match.group(1)
    version = match.group(2).strip()
    return Dependency(name=name, version=version, line=_find_line(source, name), ecosystem="pypi")


def _parse_pyproject(source: SourceFile) -> list[Dependency]:
    try:
        doc = tomllib.loads(source.text)
    except tomllib.TOMLDecodeError:
        return []
    deps: list[Dependency] = []
    project = doc.get("project")
    if isinstance(project, Mapping):
        for item in project.get("dependencies", []):
            if isinstance(item, str) and (dep := _parse_pep508_item(item, source)):
                deps.append(dep)
        opt = project.get("optional-dependencies", {})
        if isinstance(opt, Mapping):
            for group in opt.values():
                if isinstance(group, list):
                    for item in group:
                        if isinstance(item, str) and (dep := _parse_pep508_item(item, source)):
                            deps.append(dep)
    poetry_deps = doc.get("tool", {}).get("poetry", {}).get("dependencies", {})
    if isinstance(poetry_deps, Mapping):
        for name, ver in poetry_deps.items():
            if str(name).lower() == "python":
                continue
            version = str(ver.get("version", "")) if isinstance(ver, Mapping) else str(ver)
            deps.append(
                Dependency(
                    name=str(name),
                    version=version,
                    line=_find_line(source, str(name)),
                    ecosystem="pypi",
                )
            )
    return deps


def _parse_package_json(source: SourceFile) -> list[Dependency]:
    try:
        doc: Any = json.loads(source.text)
    except ValueError:
        return []
    if not isinstance(doc, Mapping):
        return []
    deps: list[Dependency] = []
    for section in ("dependencies", "devDependencies", "optionalDependencies", "peerDependencies"):
        table = doc.get(section)
        if not isinstance(table, Mapping):
            continue
        sec_line = _find_line(source, f'"{section}"')
        for name, version in table.items():
            pkg = str(name)
            line = _find_line(source, f'"{pkg}"', start_at=sec_line)
            if line == 1:
                line = _find_line(source, f'"{pkg}"')
            deps.append(Dependency(name=pkg, version=str(version), line=line, ecosystem="npm"))
    return deps


def _local_tag(tag: str) -> str:
    return tag.rsplit("}", 1)[-1]


def _parse_csproj(source: SourceFile) -> list[Dependency]:
    try:
        root = ET.fromstring(source.text)  # noqa: S314
    except ET.ParseError:
        return []
    deps: list[Dependency] = []
    for elem in root.iter():
        if _local_tag(elem.tag) != "PackageReference":
            continue
        name = elem.attrib.get("Include") or elem.attrib.get("Update")
        if not name:
            continue
        version = elem.attrib.get("Version", "")
        if not version:
            for child in elem:
                if _local_tag(child.tag) == "Version" and child.text:
                    version = child.text.strip()
                    break
        deps.append(
            Dependency(
                name=name,
                version=version,
                line=_find_line(source, name),
                ecosystem="nuget",
            )
        )
    return deps


def _parse_packages_config(source: SourceFile) -> list[Dependency]:
    try:
        root = ET.fromstring(source.text)  # noqa: S314
    except ET.ParseError:
        return []
    deps: list[Dependency] = []
    for elem in root.iter():
        if _local_tag(elem.tag) != "package":
            continue
        name = elem.attrib.get("id")
        if not name:
            continue
        deps.append(
            Dependency(
                name=name,
                version=elem.attrib.get("version", ""),
                line=_find_line(source, name),
                ecosystem="nuget",
            )
        )
    return deps


def parse_manifest(source: SourceFile) -> list[Dependency]:
    """Parse dependencies from a Python, Node.js, or .NET manifest file."""
    name = source.name.lower()
    if name == "pyproject.toml":
        return _parse_pyproject(source)
    if name == "package.json":
        return _parse_package_json(source)
    if name.endswith(".csproj"):
        return _parse_csproj(source)
    if name == "packages.config":
        return _parse_packages_config(source)
    if name.startswith("requirements") and name.endswith(".txt"):
        return _parse_requirements(source)
    return []
