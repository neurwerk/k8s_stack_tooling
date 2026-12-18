"""Stage model assignments, inspect deployments and apply saved changes."""

from __future__ import annotations

import subprocess
import time
from pathlib import Path

import questionary

from inference_runtime_manager.configuration import management_state
from inference_runtime_manager.downloader.catalog import (
    load_catalog,
    load_installed,
)
from inference_runtime_manager.downloader.config import Settings
from inference_runtime_manager.installer.assignments import (
    ALIAS_CATEGORIES,
    Assignment,
    compose_services,
    deployment_services,
    load_deployment,
    recipe,
    save_deployment,
)
from inference_runtime_manager.installer.docker import (
    DeploymentSettings,
    Docker,
)
from inference_runtime_manager.installer.pending import (
    pending_aliases,
    remember_before_edit,
)
from inference_runtime_manager.installer.upload import (
    prepare_artifact,
    transfer,
)
from inference_runtime_manager.menu_support import (
    configured_storage,
    memory_label,
    state,
    storage,
    table,
)


def select_models() -> None:
    from inference_runtime_manager.downloader.main import main as downloads

    downloads("select_models")


def upload_models() -> None:
    from inference_runtime_manager.downloader.hierarchy import browse

    root = storage()
    entries = load_installed(root / "installed.yaml").installed
    if not entries:
        print("No downloaded models. Select and download models first.")
        return
    selected = browse(load_catalog(), {(e.model_id, e.variant_id) for e in entries}, multiple=True)
    choices = [e for e in entries if (e.model_id, e.variant_id) in (selected or set())]
    if not choices:
        return
    prepared = [prepare_artifact(root, e.model_id, e.variant_id) for e in choices]
    docker = Docker(DeploymentSettings())
    if not questionary.confirm(
        f"Upload {len(prepared)} bundles to {docker.settings.docker_context}?", default=False
    ).ask():
        return
    for source, manifest in prepared:
        transfer(docker, source, manifest)
    print("Upload complete. Assign aliases, then apply when ready.")


def assign_models() -> None:
    from inference_runtime_manager.downloader.hierarchy import browse

    root = storage()
    state_root = state()
    target = DeploymentSettings().docker_context
    deployment = load_deployment(state_root, target)
    alias = questionary.select("Stable model name", choices=list(ALIAS_CATEGORIES)).ask()
    if alias is None:
        return
    catalog = load_catalog()
    candidates = []
    models = {model.id: model for model in catalog.models}
    for entry in load_installed(root / "installed.yaml").installed:
        model = models.get(entry.model_id)
        if model is None or model.category != ALIAS_CATEGORIES[alias]:
            continue
        try:
            preset = recipe(alias, entry.model_id, entry.variant_id)
        except ValueError:
            continue
        candidates.append((entry, preset["runtime"]))
    if not candidates:
        print("No downloaded model with a reviewed runtime recipe for this alias.")
        print("Unverified models can be downloaded/uploaded, but cannot be activated yet.")
        return
    selected = browse(catalog, {(e.model_id, e.variant_id) for e, _ in candidates})
    if not selected:
        return
    entry, runtime = next(
        (e, runtime) for e, runtime in candidates if (e.model_id, e.variant_id) in selected
    )
    # Check actual publication, rather than trusting a previous upload receipt.
    _, manifest = prepare_artifact(root, entry.model_id, entry.variant_id, verify=False)
    if not Docker(DeploymentSettings()).worker({"action": "present", "manifest": manifest})[
        "present"
    ]:
        raise ValueError("Upload this model to the selected target before assigning it")
    enabled = questionary.confirm("Enable when applied?", default=True).ask()
    if enabled is None:
        return
    deployment.assignments[alias] = Assignment(
        model_id=entry.model_id,
        variant_id=entry.variant_id,
        enabled=enabled,
        runtime=runtime,
    )
    remember_before_edit(state_root, DeploymentSettings(), [alias])
    save_deployment(state_root, deployment)
    print(f"Saved {alias} locally for {target}.")
    if questionary.confirm(f"Apply {alias} to {target} now?", default=False).ask():
        from inference_runtime_manager.installer.upload import provision

        provision(Docker(DeploymentSettings()), root, state_root, [alias])
    else:
        print("Choose Apply saved changes at the bottom of the main menu when ready.")


def deployment_status(remote: bool = False, verify_remote: bool = False) -> None:
    settings = Settings()
    root = settings.storage_root
    storage_ready = configured_storage(settings)
    state_root = management_state(root)
    if verify_remote and not remote:
        raise ValueError("Remote verification requires a Docker context")
    if verify_remote and not storage_ready:
        raise ValueError("Connect the configured model staging storage before full verification")
    configured = deployment_services(state_root)
    docker = Docker(DeploymentSettings()) if remote else None
    deployment = load_deployment(state_root, docker.settings.docker_context if docker else None)
    states: dict[str, tuple[str, str, str]] = {}
    if docker:
        states = docker.service_status()
    entries = (
        {(e.model_id, e.variant_id): e for e in load_installed(root / "installed.yaml").installed}
        if storage_ready
        else {}
    )
    rows = []
    for alias in ALIAS_CATEGORIES:
        assigned = alias in deployment.assignments
        preset = configured.get(alias) if assigned else None
        key = (preset["model_id"], preset["variant_id"]) if preset else None
        local = (
            "Downloaded"
            if key in entries and (root / entries[key].path).is_dir()
            else "Storage disconnected"
            if key is not None and not storage_ready
            else "Missing"
            if key is not None
            else "—"
        )
        remote_state = "Not checked"
        if docker and verify_remote and key is not None and local == "Downloaded":
            print(f"Fully verifying {alias} locally and on {docker.settings.docker_context}...")
            started = time.monotonic()
            _, manifest = prepare_artifact(root, *key)
            remote_state = (
                "Verified files"
                if docker.worker({"action": "inspect", "manifest": manifest})["present"]
                else "Missing"
            )
            print(f"{alias}: full verification completed in {time.monotonic() - started:.1f}s")
        elif docker and verify_remote and key is not None:
            remote_state = "Local files missing"
        observed = (
            next(
                (
                    service
                    for service in compose_services(alias)
                    if states.get(service, ("", "", ""))[0] == "running"
                ),
                None,
            )
            if docker and alias in configured
            else None
        )
        active = "—"
        if observed and docker:
            try:
                identity = docker.active_identity(alias, observed)
            except (OSError, ValueError, subprocess.SubprocessError):
                identity = None
            active = (
                "/".join(identity) + (" (matches)" if identity == key else " (differs)")
                if identity is not None
                else "Unknown"
            )
        service = preset["service"] if preset else "—"
        state, health, image = states.get(observed or service, ("not created", "—", ""))
        if observed and observed != service:
            service = f"{observed} (other recipe)"
        elif docker:
            service = f"{service} ({state})"
        if preset and observed == preset["service"] and image and docker:
            if not docker.image_matches(preset["runtime"], image):
                health += "; old image"
        desired = (
            f"{'ON' if preset['enabled'] else 'OFF'} {key[0]}/{key[1]} [{preset['runtime']}]"
            if preset and key
            else "Not assigned"
        )
        files = local if not verify_remote else f"Local: {local}; remote: {remote_state}"
        rows.append(
            [
                alias,
                desired,
                memory_label(preset) if preset else "—",
                active,
                f"{service} / {health}" if docker else "Not checked",
                files,
            ]
        )
    table(
        f"Deployment on {docker.settings.docker_context}" if docker else "Saved deployment plan",
        [
            "Alias",
            "Desired assignment",
            "Memory estimate",
            "Active model files",
            "Service / health",
            "Files",
        ],
        rows,
    )
    if docker:
        print(f"Docker context: {docker.settings.docker_context}")
        for service, (state, _, image) in states.items():
            if state == "running":
                print(f"Running image for {service}: {image or 'unknown'}")
        if "tts-german" in deployment.assignments and configured["tts-german"][
            "runtime"
        ].startswith("kokoro-onnx"):
            print(
                f"Packaged Kokoro setup: {memory_label(configured['tts-german'])}; "
                f"host {docker.settings.bind_address}:{docker.settings.tts_german_port}, "
                "24 kHz mono PCM/WAV output."
            )
    print(
        "Active files and container health do not prove inference; use Test endpoints to check it."
    )
    warn_vram(state_root)


def toggle_service() -> None:
    root = storage()
    state_root = state()
    settings = DeploymentSettings()
    deployment = load_deployment(state_root, settings.docker_context)
    if not deployment.assignments:
        print("Assign uploaded models before enabling a service.")
        return
    alias = questionary.select("Service", choices=list(deployment.assignments)).ask()
    if alias is None:
        return
    choice = deployment.assignments[alias]
    enabled = questionary.confirm("Enable this service?", default=not choice.enabled).ask()
    if enabled is None or enabled == choice.enabled:
        return
    choice.enabled = enabled
    remember_before_edit(state_root, settings, [alias])
    save_deployment(state_root, deployment)
    if questionary.confirm("Apply this service state now?", default=False).ask():
        from inference_runtime_manager.installer.upload import provision

        provision(Docker(settings), root, state_root, [alias])


def warn_vram(state_root: Path) -> None:
    deployment = load_deployment(state_root)
    enabled = [
        recipe(alias, choice.model_id, choice.variant_id)
        for alias, choice in deployment.assignments.items()
        if choice.enabled
    ]
    total = sum(float(preset.get("estimated_vram_gib", 0)) for preset in enabled)
    print(
        f"Enabled assignments: ~{total:g} GiB estimated GPU VRAM. "
        "CPU system RAM and downloaded model file sizes do not count toward GPU VRAM. "
        "Estimates are not reservations; measure actual GPU usage under load."
    )
    if total > 14:
        print(
            f"Warning: enabled GPU services estimate {total:g} GiB VRAM. "
            "Docker/NVIDIA cannot reserve hard per-service VRAM limits on this GPU."
        )


def apply_assignments() -> None:
    state_root = state()
    settings = DeploymentSettings()
    pending = pending_aliases(state_root, settings)
    if not pending:
        print("No saved deployment changes to apply.")
        return
    print(f"Changed services: {', '.join(pending)}")
    if questionary.confirm(
        "Apply saved changes to these services (brief downtime)?", default=False
    ).ask():
        from inference_runtime_manager.installer.upload import provision

        provision(Docker(settings), Settings().storage_root, state_root, pending)
