"""CycloneDX 1.6 BOM reporter with ML-BOM / AI component entries."""

from __future__ import annotations

import json
import re
import uuid
from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import Any
from urllib.parse import quote

from tracewire.core.engine import ScanResult
from tracewire.core.finding import Finding

CDX_SCHEMA = "http://cyclonedx.org/schema/bom-1.6.schema.json"


def _slug(value: str) -> str:
    return re.sub(r"[^A-Za-z0-9._-]+", "-", value).strip("-") or "item"


def _make_purl(ecosystem: str, package: str, version: str) -> str | None:
    exact = re.match(r"^(?:==|=|\^|~)?\s*([0-9][A-Za-z0-9._-]*)$", version.strip())
    ver_suffix = f"@{quote(exact.group(1), safe='._-')}" if exact else ""
    eco = ecosystem.lower()
    if eco == "pypi":
        return f"pkg:pypi/{quote(package.lower(), safe='._-')}{ver_suffix}"
    if eco == "npm":
        return f"pkg:npm/{quote(package, safe='@._-/')}{ver_suffix}"
    if eco == "nuget":
        return f"pkg:nuget/{quote(package, safe='._-')}{ver_suffix}"
    return None


@dataclass(slots=True)
class _ComponentAcc:
    bom_ref: str
    comp_type: str
    name: str
    provider: str
    version: str = ""
    purl: str | None = None
    kinds: set[str] = field(default_factory=set)
    occurrences: list[dict[str, Any]] = field(default_factory=list)
    _seen_occ: set[tuple[str, int]] = field(default_factory=set)

    def add_occurrence(self, file: str, line: int) -> None:
        key = (file, line)
        if key not in self._seen_occ:
            self._seen_occ.add(key)
            self.occurrences.append({"location": file, "line": line})

    def to_dict(self) -> dict[str, Any]:
        props = [{"name": "tracewire:provider", "value": self.provider}]
        if self.kinds:
            props.append({"name": "tracewire:kinds", "value": ",".join(sorted(self.kinds))})
        obj: dict[str, Any] = {
            "bom-ref": self.bom_ref,
            "type": self.comp_type,
            "name": self.name,
            "properties": props,
            "evidence": {"occurrences": self.occurrences},
        }
        if self.version:
            obj["version"] = self.version
        if self.purl:
            obj["purl"] = self.purl
        if self.comp_type == "machine-learning-model":
            obj["modelCard"] = {"modelParameters": {"task": "inference"}}
        return obj


def _component_key(finding: Finding) -> tuple[str, str, str, str, str, str | None]:
    props = finding.properties
    provider = props.get("provider", "unknown")
    kind = props.get("kind", "library")
    if kind == "model":
        model = props.get("model", finding.snippet)
        return (
            f"model:{_slug(provider)}:{_slug(model)}",
            "machine-learning-model",
            model,
            provider,
            "",
            None,
        )
    if kind == "manifest":
        eco = props.get("ecosystem", "")
        pkg = props.get("package", provider)
        ver = props.get("version", "")
        return (
            f"pkg:{_slug(eco)}:{_slug(pkg)}",
            "library",
            pkg,
            provider,
            ver,
            _make_purl(eco, pkg, ver),
        )
    return (
        f"sdk:{_slug(provider)}",
        "library",
        provider,
        provider,
        "",
        None,
    )


class CycloneDxReporter:
    name = "cyclonedx"

    def render(self, result: ScanResult) -> str:
        components: dict[str, _ComponentAcc] = {}
        services: dict[str, dict[str, Any]] = {}

        for finding in result.inventory:
            kind = finding.properties.get("kind", "")
            if kind == "mcp_server":
                srv_name = finding.properties.get("mcp_server", "mcp-server")
                ref = f"mcp:{_slug(srv_name)}"
                entry = services.setdefault(
                    ref,
                    {
                        "bom-ref": ref,
                        "name": srv_name,
                        "properties": [
                            {"name": "tracewire:provider", "value": "mcp"},
                            {"name": "tracewire:file", "value": finding.file},
                            {"name": "tracewire:line", "value": str(finding.line)},
                        ],
                    },
                )
                if "endpoint" in finding.properties:
                    eps: list[str] = entry.setdefault("endpoints", [])
                    if finding.properties["endpoint"] not in eps:
                        eps.append(finding.properties["endpoint"])
                if "command" in finding.properties:
                    entry["properties"].append(
                        {"name": "tracewire:command", "value": finding.properties["command"]}
                    )
                continue

            bom_ref, comp_type, name, provider, version, purl = _component_key(finding)
            acc = components.get(bom_ref)
            if acc is None:
                acc = _ComponentAcc(
                    bom_ref=bom_ref,
                    comp_type=comp_type,
                    name=name,
                    provider=provider,
                    version=version,
                    purl=purl,
                )
                components[bom_ref] = acc
            if not acc.version and version:
                acc.version = version
            if not acc.purl and purl:
                acc.purl = purl
            if kind:
                acc.kinds.add(kind)
            acc.add_occurrence(finding.file, finding.line)

        comp_list = [components[k].to_dict() for k in sorted(components)]
        svc_list = [services[k] for k in sorted(services)]
        dep_refs = [c["bom-ref"] for c in comp_list]

        bom: dict[str, Any] = {
            "$schema": CDX_SCHEMA,
            "bomFormat": "CycloneDX",
            "specVersion": "1.6",
            "serialNumber": f"urn:uuid:{uuid.uuid4()}",
            "version": 1,
            "metadata": {
                "timestamp": datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ"),
                "tools": {
                    "components": [
                        {
                            "type": "application",
                            "name": "tracewire",
                            "version": result.version,
                        }
                    ]
                },
                "component": {
                    "bom-ref": "root",
                    "type": "application",
                    "name": result.root.name or "repository",
                },
            },
            "components": comp_list,
            "services": svc_list,
            "dependencies": [{"ref": "root", "dependsOn": dep_refs}],
        }
        return json.dumps(bom, indent=2, ensure_ascii=False) + "\n"
