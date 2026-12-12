#!/usr/bin/env python3
"""Generate a deterministic CycloneDX 1.5 SBOM from IncidentIQ's locked manifests and Dockerfiles."""

from __future__ import annotations

import argparse
import hashlib
import json
import pathlib
import re


def parse_go_mod(path: pathlib.Path, source_label: str) -> list[dict[str, str]]:
    components: list[dict[str, str]] = []
    if not path.exists():
        return components
    in_block = False
    for raw in path.read_text(encoding="utf-8").splitlines():
        line = raw.strip()
        if line.startswith("require ("):
            in_block = True
            continue
        if in_block and line == ")":
            in_block = False
            continue
        if line.startswith("require ") and "(" not in line:
            line = line[len("require ") :].strip()
        elif not in_block:
            continue
        if not line or line.startswith("//"):
            continue
        parts = line.split()
        if len(parts) >= 2:
            name, version = parts[0], parts[1]
            components.append(
                {
                    "type": "library",
                    "name": name,
                    "version": version,
                    "purl": f"pkg:golang/{name}@{version}",
                    "group": source_label,
                }
            )
    return components


def parse_requirements_txt(path: pathlib.Path) -> list[dict[str, str]]:
    components: list[dict[str, str]] = []
    if not path.exists():
        return components
    for raw in path.read_text(encoding="utf-8").splitlines():
        line = raw.split("#", 1)[0].strip()
        if not line or line.startswith("-"):
            continue
        m = re.match(r"^([A-Za-z0-9_.-]+)(?:==|>=|~=|!=|<=)?([^\s;,]*)?", line)
        if m:
            name = m.group(1)
            ver = m.group(2) or "unpinned"
            components.append(
                {
                    "type": "library",
                    "name": name,
                    "version": ver,
                    "purl": f"pkg:pypi/{name.lower()}@{ver}",
                    "group": "ai-engine",
                }
            )
    return components


def parse_package_lock(path: pathlib.Path) -> list[dict[str, str]]:
    components: list[dict[str, str]] = []
    if not path.exists():
        return components
    data = json.loads(path.read_text(encoding="utf-8"))
    packages = data.get("packages", {})
    for pkg_path, meta in sorted(packages.items()):
        if not pkg_path.startswith("node_modules/"):
            continue
        name = pkg_path.split("node_modules/")[-1]
        ver = str(meta.get("version", ""))
        if not name or not ver:
            continue
        components.append(
            {
                "type": "library",
                "name": name,
                "version": ver,
                "purl": f"pkg:npm/{name}@{ver}",
                "group": "frontend",
            }
        )
    return components


def parse_dockerfiles(docker_dir: pathlib.Path) -> list[dict[str, str]]:
    components: list[dict[str, str]] = []
    for df in sorted(docker_dir.glob("*.Dockerfile")):
        text = df.read_text(encoding="utf-8")
        for m in re.finditer(r"(?im)^FROM\s+(\S+)", text):
            ref = m.group(1)
            if ":" in ref:
                name, ver = ref.rsplit(":", 1)
            else:
                name, ver = ref, "unspecified"
            components.append(
                {
                    "type": "container",
                    "name": name,
                    "version": ver,
                    "group": df.name,
                }
            )
    return components


def build_sbom(version: str) -> dict[str, object]:
    components: list[dict[str, str]] = []
    components.extend(parse_go_mod(pathlib.Path("backend/go.mod"), "backend"))
    components.extend(parse_go_mod(pathlib.Path("demo/go.mod"), "demo"))
    components.extend(parse_requirements_txt(pathlib.Path("ai-engine/requirements.txt")))
    components.extend(parse_package_lock(pathlib.Path("frontend/package-lock.json")))
    components.extend(parse_dockerfiles(pathlib.Path("deploy/docker")))

    seen: set[tuple[str, str, str, str]] = set()
    deduped: list[dict[str, str]] = []
    for comp in components:
        key = (
            comp.get("type", ""),
            comp.get("group", ""),
            comp.get("name", ""),
            comp.get("version", ""),
        )
        if key in seen:
            continue
        seen.add(key)
        deduped.append(comp)
    deduped.sort(key=lambda c: (c["group"], c["name"], c["version"]))

    serial_digest = hashlib.sha256(f"incidentiq-{version}".encode("utf-8")).hexdigest()
    serial_uuid = f"{serial_digest[:8]}-{serial_digest[8:12]}-4{serial_digest[13:16]}-8{serial_digest[17:20]}-{serial_digest[20:32]}"

    return {
        "bomFormat": "CycloneDX",
        "specVersion": "1.5",
        "serialNumber": f"urn:uuid:{serial_uuid}",
        "version": 1,
        "metadata": {
            "component": {
                "type": "application",
                "name": "IncidentIQ",
                "version": version,
            }
        },
        "components": deduped,
    }


def main() -> int:
    parser = argparse.ArgumentParser(description="Generate CycloneDX SBOM for IncidentIQ")
    parser.add_argument("--version", default="1.0.0-rc.1")
    parser.add_argument("--output", default="docs/security/sbom-v1.0.0-rc.1.cdx.json")
    args = parser.parse_args()

    sbom = build_sbom(args.version)
    out_path = pathlib.Path(args.output)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(json.dumps(sbom, indent=2) + "\n", encoding="utf-8")
    comps = sbom["components"]
    assert isinstance(comps, list)
    print(f"Generated CycloneDX SBOM ({len(comps)} components) at {out_path}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
