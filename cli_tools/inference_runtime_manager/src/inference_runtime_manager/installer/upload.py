"""Verify, publish, activate, and restart explicit inference services."""

from __future__ import annotations

import hashlib
import json
import subprocess
import time
from pathlib import Path
from typing import Any, Protocol

import yaml

from inference_runtime_manager.downloader.catalog import load_catalog, load_installed
from inference_runtime_manager.downloader.hierarchy import artifact_path
from inference_runtime_manager.downloader.integrity import verify_checksums
from inference_runtime_manager.downloader.models import StoredArtifact
from inference_runtime_manager.installer.assignments import (
    compose_services,
    deployment_services,
    load_deployment,
)
from inference_runtime_manager.installer.docker import Docker
from inference_runtime_manager.installer.worker import safe


class ActivationDocker(Protocol):
    def worker(self, payload: dict[str, Any]) -> dict[str, Any]: ...

    def run(self, *args: str, **kwargs: Any) -> Any: ...


def prepare_artifact(
    root: Path, model_id: str, variant_id: str, *, verify: bool = True
) -> tuple[Path, dict[str, Any]]:
    model = load_catalog().model(model_id)
    variant = model.variant(variant_id)
    source_id = variant.source or model.source
    requested_revision = variant.revision or model.revision
    entries = [
        entry
        for entry in load_installed(root / "installed.yaml").installed
        if (entry.model_id, entry.variant_id) == (model.id, variant.id)
    ]
    if len(entries) != 1:
        raise ValueError(f"Download {model.id}/{variant.id} before uploading or applying it")
    entry = entries[0]
    expected = artifact_path(model, variant, entry.revision).as_posix()
    legacy = f"models/{model.category}/{source_id}/{entry.revision}/{variant.id}"
    categoryless = Path("models", *Path(expected).parts[2:]).as_posix()
    if (
        entry.path not in (expected, legacy, categoryless)
        or entry.source != source_id
        or entry.verification != "sha256"
    ):
        raise ValueError("Installed artifact identity/path does not match the catalog")
    if requested_revision != "main" and entry.revision != requested_revision:
        raise ValueError("Installed artifact differs from the pinned catalog revision")
    source = root / entry.path
    if source.is_symlink() or not source.resolve().is_relative_to(root.resolve()):
        raise ValueError("Artifact is outside the storage root")
    artifact = StoredArtifact.model_validate(
        yaml.safe_load(safe(source, "artifact.yaml").read_text())
    )
    if artifact.schema_version != 1 or artifact.category != model.category:
        raise ValueError("Unsupported artifact schema/category")
    if artifact.companions != variant.companions:
        raise ValueError("Artifact companion sources do not match the pinned catalog")
    if artifact.http_files != variant.http_files:
        raise ValueError("Artifact HTTP sources do not match the pinned catalog")
    records = {record.path: record for record in artifact.files}
    for item in variant.http_files:
        record = records.get(item.path)
        if record is None or (record.sha256, record.size) != (item.sha256, item.size):
            raise ValueError("HTTP companion checksum differs from the pinned catalog")
    if (artifact.model_id, artifact.variant_id, artifact.source, artifact.revision) != (
        entry.model_id,
        entry.variant_id,
        entry.source,
        entry.revision,
    ):
        raise ValueError("Inventory and artifact metadata disagree")
    if entry.file_count != len(artifact.files) or entry.total_bytes != sum(
        record.size for record in artifact.files
    ):
        raise ValueError("Inventory totals disagree with the artifact")
    expected_checksums = "".join(f"{record.sha256}  {record.path}\n" for record in artifact.files)
    if safe(source, "checksums.sha256").read_text() != expected_checksums:
        raise ValueError("Checksum index disagrees with artifact metadata")
    for record in artifact.files:
        path = safe(source, record.path)
        if not verify and (not path.is_file() or path.stat().st_size != record.size):
            raise ValueError(f"Missing/resized artifact file: {record.path}")
    if verify:
        verify_checksums(source, artifact.files)
    records = [record.model_dump() for record in artifact.files]
    fingerprint = hashlib.sha256(json.dumps(records, sort_keys=True).encode()).hexdigest()
    return source, {
        "destination": f"library/{model.id}/{entry.revision}/{variant.id}/{fingerprint}",
        "source": source_id,
        "revision": entry.revision,
        "files": records,
    }


def prepare(
    model_root: Path, state_root: Path, alias: str
) -> tuple[Path, dict[str, Any], dict[str, Any]]:
    preset = deployment_services(state_root)[alias]
    return prepare_recipe(model_root, alias, preset)


def prepare_recipe(
    model_root: Path, alias: str, preset: dict[str, Any]
) -> tuple[Path, dict[str, Any], dict[str, Any]]:
    """Fully verify one selected recipe before any target modification."""
    source, manifest = prepare_artifact(model_root, preset["model_id"], preset["variant_id"])
    names = {record["path"] for record in manifest["files"]}
    required = set(preset.get("required_files", []))
    required_suffixes = tuple(preset.get("required_any_suffix", []))
    if required_suffixes and not any(name.endswith(required_suffixes) for name in names):
        raise ValueError(f"{alias}: model weights are missing")
    if not required <= names:
        raise ValueError(f"Missing model companions: {sorted(required - names)}")
    return (
        source,
        manifest,
        {
            "action": "activate",
            "alias": alias,
            "service": preset["service"],
            "runtime": preset["runtime"],
            "enabled": preset["enabled"],
            "cache_repo": preset.get("cache_repo"),
            "manifest": manifest,
        },
    )


def transfer(docker: Docker, source: Path, manifest: dict[str, Any]) -> None:
    if docker.worker({"action": "present", "manifest": manifest})["present"]:
        print("Previously verified remote bundle is present; skipping upload.")
        return
    prefixes = docker.worker({"action": "upload_status", "manifest": manifest})
    if set(prefixes) != {record["path"] for record in manifest["files"]}:
        raise ValueError("Remote upload status has unexpected paths")
    for record in manifest["files"]:
        prefix = prefixes[record["path"]]
        offset = prefix.get("offset")
        if type(offset) is not int or not 0 <= offset <= record["size"]:
            raise ValueError("Invalid remote resume offset")
        digest = hashlib.sha256()
        with safe(source, record["path"]).open("rb") as stream:
            remaining = offset
            while remaining:
                chunk = stream.read(min(remaining, 8 * 1024 * 1024))
                if not chunk:
                    raise ValueError("Local artifact shortened during resume verification")
                digest.update(chunk)
                remaining -= len(chunk)
        if digest.hexdigest() != prefix.get("sha256"):
            raise ValueError("Remote upload prefix differs; staged data preserved")
    resumed = sum(prefix["offset"] for prefix in prefixes.values())
    print(f"Verified {resumed} previously uploaded bytes; sending remaining bytes.")
    process = subprocess.Popen(
        docker.worker_command(), env=docker.environment, stdin=subprocess.PIPE
    )
    assert process.stdin is not None
    try:
        process.stdin.write(
            (
                json.dumps({"action": "receive", "manifest": manifest, "prefixes": prefixes}) + "\n"
            ).encode()
        )
        process.stdin.flush()
        for record in manifest["files"]:
            offset = prefixes[record["path"]]["offset"]
            with safe(source, record["path"]).open("rb") as stream:
                stream.seek(offset)
                remaining = record["size"] - offset
                while remaining:
                    chunk = stream.read(min(remaining, 8 * 1024 * 1024))
                    if not chunk:
                        raise ValueError("Local artifact shortened during upload")
                    process.stdin.write(chunk)
                    remaining -= len(chunk)
        process.stdin.close()
        if process.wait() != 0:
            raise ValueError("Remote publication failed")
    finally:
        if not process.stdin.closed:
            try:
                process.stdin.close()
            except BrokenPipeError:
                pass
        if process.poll() is None:
            process.kill()
            process.wait()


def activate_with_rollback(
    docker: ActivationDocker,
    application: dict[str, Any],
    states: dict[str, tuple[str, str, str]],
) -> None:
    """Activate one recipe and restore the previous running service on failure."""
    alias = application["alias"]
    service = application["service"]
    services = compose_services(alias)
    previous_services = [
        name for name in services if states.get(name, ("", "", ""))[0] == "running"
    ]
    if len(previous_services) > 1:
        raise ValueError(f"{alias}: multiple mutually exclusive services are running")
    previous_destination = docker.worker({"action": "active_destination", "alias": alias})[
        "destination"
    ]
    alternatives = set(services) - {service}
    try:
        if alternatives:
            docker.run("stop", *sorted(alternatives))
        started = time.monotonic()
        docker.worker(application)
        print(f"{service}: activation {time.monotonic() - started:.1f}s")
        started = time.monotonic()
        docker.run(
            "up",
            "--pull",
            "never",
            "-d",
            "--no-deps",
            "--force-recreate",
            "--wait",
            "--wait-timeout",
            "300",
            service,
        )
        print(f"{service}: startup/health {time.monotonic() - started:.1f}s")
    except (OSError, subprocess.SubprocessError, ValueError, KeyboardInterrupt) as exc:
        try:
            docker.run("stop", service)
            docker.worker(
                {
                    "action": "restore_active",
                    "alias": alias,
                    "destination": previous_destination,
                }
            )
            for previous_service in previous_services:
                docker.run(
                    "up",
                    "--pull",
                    "never",
                    "-d",
                    "--no-deps",
                    "--wait",
                    "--wait-timeout",
                    "300",
                    previous_service,
                )
        except (OSError, subprocess.SubprocessError, ValueError) as rollback_exc:
            raise RuntimeError(f"{alias}: activation and rollback failed") from rollback_exc
        if isinstance(exc, KeyboardInterrupt):
            raise
        raise RuntimeError(f"{alias}: activation failed; previous service restored") from exc


def provision(
    docker: Docker | None,
    model_root: Path,
    state_root: Path,
    aliases: list[str],
    dry_run: bool = False,
) -> None:
    from inference_runtime_manager.installer.pending import record_applied, snapshots

    if docker is not None:
        load_deployment(state_root, docker.settings.docker_context)
    configured = deployment_services(state_root)
    if any(alias not in configured for alias in aliases):
        raise ValueError("Unknown inference service")
    enabled = [alias for alias in aliases if configured[alias]["enabled"]]
    disabled = [alias for alias in aliases if not configured[alias]["enabled"]]
    if (
        docker is not None
        and "docling-standard" in enabled
        and not (docker.settings.api_key_for("docling-standard") or "").strip()
    ):
        raise ValueError("Set DOCLING_SERVE_API_KEY before activating official Docling Serve")
    if docker is not None and "diarization-general" in enabled:
        direct_key = docker.settings.api_key_for("diarization-general")
        gateway_key = docker.settings.api_key_for("diarization-gateway")
        if not (direct_key or gateway_key):
            raise ValueError("Configure a direct or gateway key before activating diarization")
        if gateway_key and gateway_key == direct_key:
            raise ValueError("The diarization gateway key must differ from the direct service key")
    if docker is not None and "llm-general" in enabled:
        docker.settings.validate_llm_context(configured["llm-general"]["model_id"])
    desired = snapshots(state_root, docker.settings) if docker is not None and not dry_run else {}
    states = docker.service_status() if docker is not None and not dry_run else {}
    unchanged = []
    changed = []
    for alias in enabled:
        preset = configured[alias]
        alternatives = set(compose_services(alias)) - {preset["service"]}
        state, health, image = states.get(preset["service"], ("", "", ""))
        if (
            docker is not None
            and state == "running"
            and health == "healthy"
            and docker.image_matches(preset["runtime"], image)
            and docker.runtime_settings_match(preset["service"])
            and not any(
                states.get(service, ("", "", ""))[0] == "running" for service in alternatives
            )
        ):
            try:
                active = docker.active_identity(alias, preset["service"])
            except (OSError, subprocess.SubprocessError):
                active = None
            if active == (preset["model_id"], preset["variant_id"]):
                unchanged.append(alias)
                continue
        changed.append(alias)
    for alias in unchanged:
        print(f"{alias}: healthy with matching model files and image; no restart needed.")
    disabled = [
        alias
        for alias in disabled
        if docker is None
        or dry_run
        or any(
            states.get(service, ("", "", ""))[0] == "running" for service in compose_services(alias)
        )
    ]
    prepared = []
    for alias in changed:
        print(f"{alias}: verifying local model checksums...", flush=True)
        started = time.monotonic()
        prepared.append(prepare(model_root, state_root, alias))
        print(f"{alias}: local verification {time.monotonic() - started:.1f}s")
    for source, manifest, application in prepared:
        print(f"{application['alias']}: {source} -> /models/{manifest['destination']}")
        alternatives = set(compose_services(application["alias"])) - {application["service"]}
        if alternatives:
            print(f"{application['alias']}: stop alternatives {', '.join(sorted(alternatives))}")
    for alias in disabled:
        print(f"{alias}: stop {', '.join(compose_services(alias))}")
    if dry_run:
        return
    if docker is None:
        raise ValueError("A Docker target is required for publication")
    record_applied(
        state_root,
        docker.settings.docker_context,
        {
            alias: desired[alias]
            for alias in aliases
            if alias in desired and alias not in changed and alias not in disabled
        },
    )
    for source, manifest, application in prepared:
        print(f"{application['alias']}: checking remote bundle...", flush=True)
        started = time.monotonic()
        transfer(docker, source, manifest)
        print(f"Remote bundle check/upload: {time.monotonic() - started:.1f}s")
    for _, _, application in prepared:
        activate_with_rollback(docker, application, states)
        alias = application["alias"]
        if alias in desired:
            record_applied(state_root, docker.settings.docker_context, {alias: desired[alias]})
    for alias in disabled:
        docker.run("stop", *compose_services(alias))
        if alias in desired:
            record_applied(state_root, docker.settings.docker_context, {alias: desired[alias]})
    if not prepared and not disabled:
        print("Remote deployment already matches the saved assignments.")
