#!/usr/bin/env python3
"""Validate Dockerfiles and Kubernetes manifests for IncidentIQ deployment hardening."""

from __future__ import annotations

import pathlib
import re
import sys


def verify_dockerfiles(docker_dir: pathlib.Path) -> list[str]:
    errors: list[str] = []
    dockerfiles = sorted(docker_dir.glob("*.Dockerfile"))
    if not dockerfiles:
        return ["No *.Dockerfile files found under deploy/docker/"]

    for df in dockerfiles:
        text = df.read_text(encoding="utf-8")
        if re.search(r"(?i)^FROM\s+\S+:latest\b", text, re.MULTILINE):
            errors.append(f"{df}: floating :latest tag is disallowed")
        if not re.search(r"(?m)^USER\s+(?!0\b|root\b)\S+", text):
            errors.append(f"{df}: missing non-root USER directive")
    return errors


def verify_k8s(k8s_dir: pathlib.Path) -> list[str]:
    errors: list[str] = []
    manifests = sorted(k8s_dir.glob("*.yaml"))
    if not manifests:
        return ["No *.yaml manifests found under deploy/kubernetes/"]

    for path in manifests:
        text = path.read_text(encoding="utf-8")
        if re.search(r"image:\s*\S+:latest\b", text):
            errors.append(f"{path}: floating :latest image tag is disallowed")

        is_workload = (
            "kind: Deployment" in text
            or "kind: StatefulSet" in text
            or "kind: Job" in text
        )
        if is_workload:
            for required in (
                "runAsNonRoot: true",
                "allowPrivilegeEscalation: false",
                "requests:",
                "limits:",
                'drop: ["ALL"]',
            ):
                if required not in text:
                    errors.append(f"{path}: missing {required!r}")

        if "kind: Deployment" in text or "kind: StatefulSet" in text:
            if "readinessProbe:" not in text or "livenessProbe:" not in text:
                errors.append(f"{path}: missing readinessProbe or livenessProbe")

    pg_path = k8s_dir / "postgres-statefulset.yaml"
    if not pg_path.exists() or "volumeClaimTemplates:" not in pg_path.read_text(
        encoding="utf-8"
    ):
        errors.append("postgres-statefulset.yaml must define persistent volumeClaimTemplates")

    return errors


def main() -> int:
    errors = verify_dockerfiles(pathlib.Path("deploy/docker")) + verify_k8s(
        pathlib.Path("deploy/kubernetes")
    )
    if errors:
        for err in errors:
            print(f"ERROR: {err}", file=sys.stderr)
        return 1
    print("Deployment verification passed (Dockerfiles & Kubernetes manifests).")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
