"""Synthetic Git repositories and release documents for add-on tests."""

import subprocess
from pathlib import Path
from typing import Any

import yaml


def git(root: Path | str, *args: str) -> str:
    return subprocess.run(
        ["git", "-C", str(root), *args], capture_output=True, text=True, check=True
    ).stdout.strip()


def commit_fixture(root: Path, message: str = "synthetic fixture") -> str:
    git(root, "add", ".")
    git(
        root,
        "-c",
        "user.name=Test",
        "-c",
        "user.email=test@example.test",
        "-c",
        "commit.gpgsign=false",
        "commit",
        "-m",
        message,
    )
    return git(root, "rev-parse", "HEAD")


def write(path: Path, value: object) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(yaml.safe_dump(value))


def addon_manifest(name: str = "synthetic") -> dict[str, Any]:
    return {
        "apiVersion": "addons.neurwerk.com/v1alpha2",
        "kind": "AddonRelease",
        "metadata": {"name": name},
        "spec": {
            "version": "1.0.0",
            "status": "staged",
            "sourceName": name,
            "configurationKey": name,
            "prerequisites": {"base": "0.4.0", "tooling": "0.14.0", "stackSetup": "0.7.0"},
            "packages": [{"name": "app", "path": "releases/app"}],
        },
    }


def source_ref(name: str) -> dict[str, str]:
    return {"kind": "GitRepository", "namespace": "flux-system", "name": name}


def addon_selection(name: str, base: str) -> dict[str, Any]:
    return {
        "apiVersion": "addons.neurwerk.com/v1alpha2",
        "kind": "AddonSelection",
        "baseSourceRef": source_ref(base),
        "addons": [{"id": name, "sourceRef": source_ref(name)}],
    }


def helm_release(
    name: str, chart: str, source: dict[str, str], *, namespace: str = "app"
) -> dict[str, Any]:
    return {
        "apiVersion": "helm.toolkit.fluxcd.io/v2",
        "kind": "HelmRelease",
        "metadata": {"namespace": namespace, "name": name},
        "spec": {"chart": {"spec": {"chart": chart, "sourceRef": source}}},
    }


def typed_resources(resources: list[dict]) -> list[dict]:
    for resource in resources:
        resource.setdefault(
            "apiVersion",
            {
                "GitRepository": "source.toolkit.fluxcd.io/v1",
                "Kustomization": "kustomize.toolkit.fluxcd.io/v1",
            }.get(resource["kind"], "v1"),
        )
    return resources
