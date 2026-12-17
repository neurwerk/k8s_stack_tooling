"""Actual Kustomize patch semantics govern ownership and effective resource reads."""

import tempfile

import pytest
import yaml

from k8s_stack_tooling.addons import ContractError, check
from k8s_stack_tooling.addons.validation import check_client, render_stage
from tests.addon_fixtures import (
    addon_manifest,
    addon_selection,
    commit_fixture,
    git,
    source_ref,
    write,
)


def package(path, objects):
    path.mkdir(parents=True, exist_ok=True)
    (path / "objects.yaml").write_text(yaml.safe_dump_all(objects))
    write(path / "kustomization.yaml", {"resources": ["objects.yaml"]})


def test_inline_delete_honors_ownership_handoff_but_remaining_claim_still_fails(tmp_path):
    base, client, addon = [tmp_path / name for name in ("base", "client", "addon")]
    aggregate = {
        "apiVersion": "external-secrets.io/v1",
        "kind": "ExternalSecret",
        "metadata": {"namespace": "app", "name": "aggregate"},
        "spec": {
            "secretStoreRef": {"name": "store", "kind": "SecretStore"},
            "target": {"name": "password"},
            "data": [
                {
                    "secretKey": "password",
                    "remoteRef": {"key": "platform/database", "property": "password"},
                }
            ],
        },
    }
    package(base / "releases/shared", [aggregate])
    write(base / "release/manifest.yaml", {"spec": {"version": "1.0.0"}})
    git(base, "init", "-b", "main")
    revision = commit_fixture(base)
    manifest = addon_manifest()
    manifest["spec"]["prerequisites"]["base"] = "1.0.0"
    manifest["spec"]["inputs"] = [
        {"kind": "Secret", "namespace": "app", "name": "password", "owner": "client"}
    ]
    write(addon / "release/manifest.yaml", manifest)
    package(
        addon / "releases/app",
        [{"apiVersion": "v1", "kind": "Namespace", "metadata": {"name": "app"}}],
    )
    dedicated = {**aggregate, "metadata": {"namespace": "app", "name": "dedicated"}}
    package(client / "resources", [dedicated])

    def source(name, commit):
        return {
            "apiVersion": "source.toolkit.fluxcd.io/v1",
            "kind": "GitRepository",
            "metadata": {"namespace": "flux-system", "name": name},
            "spec": {
                "interval": "1m",
                "ref": {"commit": commit},
                "url": f"https://example.test/{name}.git",
            },
        }

    def stage(name, source_name, path):
        return {
            "apiVersion": "kustomize.toolkit.fluxcd.io/v1",
            "kind": "Kustomization",
            "metadata": {"namespace": "flux-system", "name": name},
            "spec": {
                "interval": "1m",
                "path": path,
                "sourceRef": source_ref(source_name),
                "wait": True,
            },
        }

    shared = stage("shared", "k8s-stack", "releases/shared")
    resources = [
        source("k8s-stack", revision),
        source("synthetic", "a" * 40),
        source("flux-system", "b" * 40),
        shared,
        stage("dedicated", "flux-system", "resources"),
        stage("app", "synthetic", "releases/app"),
    ]
    package(client / "clusters/test", resources)
    write(client / "config/addons.yaml", addon_selection("synthetic", "k8s-stack"))
    definition = check(addon)
    with pytest.raises(ContractError, match="overlapping ownership"):
        check_client([(addon, definition)], client, base=base, cluster_dir="clusters/test")
    shared["spec"]["patches"] = [
        {
            "patch": yaml.safe_dump(
                {
                    "apiVersion": "external-secrets.io/v1",
                    "kind": "ExternalSecret",
                    "metadata": {"namespace": "app", "name": "aggregate"},
                    "$patch": "delete",
                }
            )
        }
    ]
    package(client / "clusters/test", resources)
    check_client([(addon, definition)], client, base=base, cluster_dir="clusters/test")
    package(
        base / "releases/shared",
        [aggregate, {**aggregate, "metadata": {"namespace": "app", "name": "leftover"}}],
    )
    with pytest.raises(ContractError, match="overlapping ownership"):
        check_client(
            [(addon, definition)],
            client,
            base=base,
            base_candidate=base,
            cluster_dir="clusters/test",
        )


def test_inline_json_patch_changes_effective_image_without_interpreting_code(tmp_path):
    package(
        tmp_path / "app",
        [
            {
                "apiVersion": "batch/v1",
                "kind": "Job",
                "metadata": {"name": "task"},
                "spec": {
                    "template": {
                        "spec": {"containers": [{"name": "app", "image": "example.test/app:1.0.0"}]}
                    }
                },
            }
        ],
    )
    stage = {
        "spec": {
            "path": "app",
            "patches": [
                {
                    "target": {"kind": "Job", "name": "task"},
                    "patch": '[{"op":"replace","path":"/spec/template/spec/containers/0/image",'
                    '"value":"example.test/app:2.0.0"}]',
                }
            ],
        }
    }
    result = render_stage(stage, tmp_path)
    assert (
        result[0]["spec"]["template"]["spec"]["containers"][0]["image"] == "example.test/app:2.0.0"
    )
    stage["spec"]["patches"] = [{"path": "../../outside.yaml"}]
    with pytest.raises(ContractError, match="inline"):
        render_stage(stage, tmp_path)


def test_inline_patch_with_symlinked_temporary_parent(tmp_path, monkeypatch):
    physical = tmp_path / "private" / "var" / "tmp"
    physical.mkdir(parents=True)
    alias = tmp_path / "var"
    alias.symlink_to(physical.parent, target_is_directory=True)
    # Model macOS /var -> /private/var, including tempfile's cached directory.
    monkeypatch.setattr(tempfile, "tempdir", str(alias / "tmp"))
    root = physical / "repository"
    package(
        root / "app",
        [
            {
                "apiVersion": "v1",
                "kind": "ConfigMap",
                "metadata": {"name": "settings"},
                "data": {"mode": "original"},
            }
        ],
    )
    stage = {
        "spec": {
            "path": "app",
            "patches": [
                {
                    "target": {"kind": "ConfigMap", "name": "settings"},
                    "patch": '[{"op":"replace","path":"/data/mode","value":"patched"}]',
                }
            ],
        }
    }

    result = render_stage(stage, root)

    assert len(result) == 1
    assert result[0]["data"] == {"mode": "patched"}
