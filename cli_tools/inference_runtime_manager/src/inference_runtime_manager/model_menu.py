"""Choose a model and prepare its runtime on the selected workstation profile."""

from __future__ import annotations

import subprocess
from pathlib import Path
from typing import Any

import questionary

from inference_runtime_manager.configuration import management_state
from inference_runtime_manager.configuration import state_root as workstation_state_root
from inference_runtime_manager.downloader.catalog import (
    load_catalog,
    load_installed,
    load_queue,
    write_queue,
)
from inference_runtime_manager.downloader.config import Settings
from inference_runtime_manager.downloader.main import download_selections
from inference_runtime_manager.downloader.models import AvailableCatalog, DownloadQueue, Selection
from inference_runtime_manager.downloader.presentation import format_bytes
from inference_runtime_manager.downloader.selection import (
    partition_queue,
    review_obsolete_queue,
)
from inference_runtime_manager.installer.assignments import (
    Assignment,
    deployment_services,
    load_deployment,
    recipe,
    save_deployment,
)
from inference_runtime_manager.installer.docker import (
    DeploymentSettings,
    Docker,
    service_recipes,
)
from inference_runtime_manager.installer.images import (
    image_names_for_runtime,
    local_images_ready,
    prepare_local_images,
)
from inference_runtime_manager.installer.pending import (
    mark_unconfirmed,
    record_applied,
    remember_before_edit,
    snapshots,
)
from inference_runtime_manager.installer.upload import (
    prepare_recipe,
    provision,
)
from inference_runtime_manager.menu_support import configured_storage, memory_label, table
from inference_runtime_manager.settings_menu import (
    configured_environment,
    llm_configuration,
    llm_settings_rows,
)

SERVICE_CATEGORIES = {
    "Text": ("llm",),
    "PII": ("ner", "ner-english", "ner-multilingual"),
    "Audio": ("asr", "tts", "vad", "diarization"),
    "Images & documents": ("vlm", "image-ocr", "document-parsing", "image-generation"),
}
CATEGORY_GUIDES = {
    "image-ocr": (
        "Image OCR",
        "Reads text from images for private attachment inspection.",
        "vlm-images",
    ),
    "document-parsing": (
        "Structured document parsing",
        "Standard layout/OCR inference or full-page VLM document parsing.",
        "vlm-documents",
    ),
    "asr": ("Speech recognition", "Converts spoken audio into text.", "stt-general"),
    "tts": ("Text-to-speech", "Generates spoken audio from text.", "tts-german"),
    "vad": (
        "Voice activity detection",
        "Finds the parts of an audio recording that contain speech.",
        "vad-general",
    ),
    "diarization": (
        "Speaker diarization",
        "Reports who spoke when, including overlapping speakers.",
        "diarization-general",
    ),
    "llm": (
        "Language models",
        "Generate text and answer text-based questions.",
        "llm-general",
    ),
    "vlm": (
        "General vision",
        "Interprets image content and answers questions about it.",
        "vlm-general",
    ),
    "ner": (
        "German named-entity recognition",
        "Detects potentially identifying information in German text on the GPU.",
        "ner-german",
    ),
    "ner-english": (
        "English named-entity recognition",
        "Detects potentially identifying information in English text on the GPU.",
        "ner-english",
    ),
    "ner-multilingual": (
        "Multilingual named-entity recognition (GLiNER)",
        "Detects PII and PHI spans in multiple languages using one model.",
        "ner-multilingual",
    ),
    "image-generation": (
        "Image generation",
        "Creates or edits images from instructions; no runtime is configured yet.",
        "image-generation-general",
    ),
}
RUNTIME_NAMES = {
    "docling-standard-cuda": "Official Docling Serve CUDA",
    "vllm": "vLLM",
    "llama.cpp": "llama.cpp",
    "speaches": "Speaches",
    "speaches-cpu": "Speaches CPU",
    "kokoro": "Kokoro ONNX",
    "chatterbox": "Chatterbox",
    "kserve": "KServe",
    "gliner": "GLiNER",
    "gliner-cpu": "GLiNER CPU",
}


def runtime_family(runtime: str) -> str:
    if runtime.startswith("vllm"):
        return "vllm"
    if runtime.startswith("llama.cpp"):
        return "llama.cpp"
    if runtime.startswith("kokoro-onnx"):
        return "kokoro"
    return runtime


def add_to_download_queue(state_root: Path, selection: Selection) -> None:
    catalog = load_catalog()
    queue = load_queue(state_root / "download.yaml")
    current, obsolete = partition_queue(catalog, queue)
    if obsolete:
        reviewed = review_obsolete_queue(catalog, queue, print)
        if reviewed is None:
            return
        current = reviewed
    selected = [
        item
        for item in current.selected
        if (item.model_id, item.variant_id) != (selection.model_id, selection.variant_id)
    ]
    selected.append(selection)
    write_queue(state_root / "download.yaml", DownloadQueue(schemaVersion=1, selected=selected))
    print(f"Added {selection.model_id}/{selection.variant_id} to the download queue.")


def select_recipe(alias: str, catalog: AvailableCatalog) -> dict[str, Any] | None:
    from inference_runtime_manager.downloader.hierarchy import browse

    recipes = service_recipes().get(alias, [])
    selected = browse(catalog, {(item["model_id"], item["variant_id"]) for item in recipes})
    if not selected:
        return None
    return next(item for item in recipes if (item["model_id"], item["variant_id"]) in selected)


def show_current_category_status(
    alias: str,
    title: str,
    catalog: AvailableCatalog,
    settings: Settings,
    docker_settings: DeploymentSettings,
    state_root: Path,
) -> bool:
    """Show saved, workstation and live target state before changing a category."""
    deployment = load_deployment(state_root, docker_settings.docker_context)
    choice = deployment.assignments.get(alias)
    preset = recipe(alias, choice.model_id, choice.variant_id) if choice is not None else None
    model_name = (
        catalog.model(choice.model_id).display_name if choice is not None else "Not configured"
    )
    variant = choice.variant_id if choice is not None else "—"
    runtime = (
        RUNTIME_NAMES.get(runtime_family(preset["runtime"]), preset["runtime"])
        if preset is not None
        else "Not configured"
    )
    desired = "Not configured"
    if choice is not None:
        desired = "Enabled" if choice.enabled else "Disabled"
    model_files = "—"
    runtime_image = "—"
    if choice is not None and preset is not None:
        if configured_storage(settings):
            installed = load_installed(settings.storage_root / "installed.yaml")
            entry = next(
                (
                    item
                    for item in installed.installed
                    if (item.model_id, item.variant_id) == (choice.model_id, choice.variant_id)
                ),
                None,
            )
            model_files = (
                "Downloaded"
                if entry is not None and (settings.storage_root / entry.path).is_dir()
                else "Missing"
            )
        else:
            model_files = "Storage disconnected"
        runtime_image = (
            "Ready"
            if local_images_ready(settings, image_names_for_runtime(preset["runtime"]))
            else "Missing"
        )

    target_service = "Target unavailable"
    active_model = "Unknown"
    llm_command = None
    manual_test_ready = False
    try:
        docker = Docker(docker_settings)
        states = docker.service_status()
        recipes = service_recipes()[alias]
        running = [
            item for item in recipes if states.get(item["service"], ("", "", ""))[0] == "running"
        ]
        if len(running) > 1:
            target_service = "Multiple mutually exclusive services are running"
            active_model = "Ambiguous"
        elif running:
            running_preset = running[0]
            if alias == "llm-general":
                llm_command = docker.service_command(running_preset["service"])
            _, health, _ = states[running_preset["service"]]
            running_runtime = RUNTIME_NAMES.get(
                runtime_family(running_preset["runtime"]), running_preset["runtime"]
            )
            target_service = f"{running_preset['service']}: running / {health} ({running_runtime})"
            identity = docker.active_identity(alias, running_preset["service"])
            if identity is None:
                active_model = "Active model link unavailable"
            else:
                active_name = catalog.model(identity[0]).display_name
                active_model = f"{active_name} / {identity[1]}"
                if choice is not None and identity != (choice.model_id, choice.variant_id):
                    active_model += " (differs from saved assignment)"
            manual_test_ready = bool(
                choice is not None
                and choice.enabled
                and preset is not None
                and running_preset["service"] == preset["service"]
                and health == "healthy"
                and identity == (choice.model_id, choice.variant_id)
            )
        else:
            known = [
                f"{item['service']}: {states[item['service']][0]}"
                for item in recipes
                if item["service"] in states
            ]
            target_service = ", ".join(known) if known else "No container"
            active_model = "None running"
    except (OSError, subprocess.SubprocessError, ValueError):
        pass

    table(
        f"Current {alias} status",
        ["Component", "Current state"],
        [
            ["Saved model", model_name],
            ["Saved variant", variant],
            ["Saved runtime", runtime],
            ["Memory estimate", memory_label(preset) if preset else "—"],
            ["Desired service state", desired],
            ["Model files", model_files],
            ["Workstation runtime image", runtime_image],
            [f"Target ({docker_settings.docker_context})", target_service],
            ["Active target model", active_model],
        ]
        + (
            llm_settings_rows(
                docker_settings,
                preset["model_id"]
                if preset
                else deployment_services(state_root)[alias]["model_id"],
                llm_command,
            )
            if alias == "llm-general"
            else []
        ),
    )
    return manual_test_ready


def choose_task(catalog: AvailableCatalog) -> tuple[str, str] | None:
    """Return a deployable service alias and its menu title, or cancel."""
    available_groups = {model.browse_group for model in catalog.models}
    deployable_aliases = set(service_recipes())
    available_tasks = {
        key
        for key in CATEGORY_GUIDES
        if key in available_groups or (key.startswith("ner-") and "ner" in available_groups)
    }
    while True:
        category = questionary.select(
            "Which category would you like to configure?",
            choices=[
                questionary.Choice(label, value=label)
                for label, tasks in SERVICE_CATEGORIES.items()
                if available_tasks.intersection(tasks)
            ]
            + [questionary.Choice("Back", value="back")],
        ).ask()
        if category in (None, "back"):
            return None
        group = questionary.select(
            f"{category} — which task would you like to configure?",
            choices=[
                questionary.Choice(
                    CATEGORY_GUIDES[key][0]
                    if key == "document-parsing"
                    else f"{CATEGORY_GUIDES[key][0]} — {CATEGORY_GUIDES[key][2]}",
                    value=key,
                    description=CATEGORY_GUIDES[key][1],
                    disabled=(
                        None
                        if CATEGORY_GUIDES[key][2] in deployable_aliases
                        else "No deployable runtime is configured"
                    ),
                )
                for key in SERVICE_CATEGORIES[category]
                if key in available_tasks
            ]
            + [questionary.Choice("Back", value="back")],
        ).ask()
        if group is None:
            return None
        if group != "back":
            break
    title, description, alias = CATEGORY_GUIDES[group]
    if group == "document-parsing":
        alias = questionary.select(
            "Document parsing approach",
            choices=[
                questionary.Choice(
                    "Docling Serve — Heron + TableFormer + RapidOCR", value="docling-standard"
                ),
                questionary.Choice("VLM — Granite-Docling", value="vlm-documents"),
                questionary.Choice("Back", value="back"),
            ],
        ).ask()
        if not isinstance(alias, str) or alias == "back":
            return None
    print(f"\n{title}: {description}")
    if alias not in deployable_aliases:
        print("This category is catalog-only; no deployable runtime is configured.")
        return None
    return str(alias), title


def guided_models() -> None:
    environment = configured_environment()
    if environment is None:
        return
    settings, docker_settings = environment
    catalog = load_catalog()
    task = choose_task(catalog)
    if task is None:
        return
    alias, title = task
    local_state_root = workstation_state_root()
    status_state_root = (
        local_state_root
        if (local_state_root / "deployment.json").is_file()
        else settings.storage_root
        if (settings.storage_root / "deployment.json").is_file()
        else local_state_root
    )
    manual_test_ready = show_current_category_status(
        alias, title, catalog, settings, docker_settings, status_state_root
    )
    action = questionary.select(
        "What would you like to do?",
        choices=[
            questionary.Choice("Change model or runtime", value="change"),
            *(
                [questionary.Choice("Context tokens and KV cache", value="llm-settings")]
                if alias == "llm-general"
                else []
            ),
            questionary.Choice(
                "Run manual endpoint test",
                value="test",
                disabled=None if manual_test_ready else "No matching healthy service is running",
            ),
            questionary.Choice("Back", value="back"),
        ],
    ).ask()
    if action == "llm-settings":
        llm_configuration()
        return
    if action == "test":
        from inference_runtime_manager.installer.api_tests import test_individual

        test_individual(alias)
        return
    if action == "change":
        change_model(alias, title, catalog, settings, docker_settings)


def change_model(
    alias: str,
    title: str,
    catalog: AvailableCatalog,
    settings: Settings,
    docker_settings: DeploymentSettings,
) -> None:
    """Prepare local artifacts before requesting authorization for remote changes."""
    state_root = management_state(settings.storage_root)
    preset = select_recipe(alias, catalog)
    if preset is None:
        return
    model = catalog.model(preset["model_id"])
    if alias == "llm-general":
        docker_settings.validate_llm_context(model.id)
    variant = model.variant(preset["variant_id"])
    selection = Selection(modelId=model.id, variantId=variant.id)
    storage_ready = configured_storage(settings)
    installed = load_installed(settings.storage_root / "installed.yaml") if storage_ready else None
    local_model = bool(
        installed
        and any(
            (entry.model_id, entry.variant_id) == (model.id, variant.id)
            and (settings.storage_root / entry.path).is_dir()
            for entry in installed.installed
        )
    )
    runtime_images = image_names_for_runtime(preset["runtime"])
    runtime_ready = local_images_ready(settings, runtime_images)
    table(
        f"{title} selection",
        ["Component", "Selection", "Status"],
        [
            [
                "Runtime",
                RUNTIME_NAMES.get(runtime_family(preset["runtime"]), preset["runtime"]),
                "Ready" if runtime_ready else "Missing",
            ],
            ["Model", model.display_name, "Downloaded" if local_model else "Missing"],
            ["Variant", variant.id, format_bytes(variant.estimated_download_bytes)],
            [
                "Staging storage",
                str(settings.storage_root),
                "Available" if storage_ready else "Disconnected",
            ],
            ["Target", docker_settings.docker_context, alias],
        ],
    )
    if not local_model:
        action = questionary.select(
            "Model files are not available locally",
            choices=[
                questionary.Choice(
                    "Download now",
                    value="download",
                    disabled=None if storage_ready else "Staging storage is disconnected",
                ),
                questionary.Choice("Add to download queue for later", value="queue"),
                questionary.Choice("Back", value="back"),
            ],
        ).ask()
        if action == "queue":
            add_to_download_queue(state_root, selection)
            return
        if action != "download":
            return
        download_selections([selection])
    if not runtime_ready:
        if not questionary.confirm(
            f"Prepare the required {RUNTIME_NAMES.get(runtime_family(preset['runtime']), preset['runtime'])} runtime on this workstation?",
            default=True,
        ).ask():
            print("Model retained for later; runtime was not prepared.")
            return
        prepare_local_images(settings, runtime_images)
    if not questionary.confirm(
        f"Install the runtime and activate {model.display_name} on {docker_settings.docker_context}?",
        default=False,
    ).ask():
        print("Model and runtime retained for later activation.")
        return
    docker = Docker(docker_settings)
    deployment = load_deployment(state_root, docker_settings.docker_context)
    previous = deployment.model_copy(deep=True)
    deployment.assignments[alias] = Assignment(
        model_id=model.id,
        variant_id=variant.id,
        enabled=True,
        runtime=preset["runtime"],
    )
    try:
        prepare_recipe(settings.storage_root, alias, preset)
        remember_before_edit(state_root, docker_settings, [alias])
        save_deployment(state_root, deployment)
        docker.install(settings, runtime_images)
        provision(docker, settings.storage_root, state_root, [alias])
    except BaseException:
        save_deployment(state_root, previous)
        raise
    print(
        f"{title} is ready: {model.display_name} on {RUNTIME_NAMES.get(runtime_family(preset['runtime']), preset['runtime'])}."
    )
    if questionary.confirm("Run the manual endpoint test now?", default=True).ask():
        from inference_runtime_manager.installer.api_tests import test_individual

        test_individual(alias)


def runtime_updates() -> None:
    environment = configured_environment()
    if environment is None:
        return
    settings, docker_settings = environment
    recipes = [item for values in service_recipes().values() for item in values]
    families = list(dict.fromkeys(runtime_family(item["runtime"]) for item in recipes))
    family = questionary.select(
        "Runtime to prepare or update",
        choices=[
            questionary.Choice(RUNTIME_NAMES.get(item, item), value=item) for item in families
        ],
    ).ask()
    if family is None:
        return
    matching = [item for item in recipes if runtime_family(item["runtime"]) == family]
    names = list(
        dict.fromkeys(
            name for item in matching for name in image_names_for_runtime(item["runtime"])
        )
    )
    if not questionary.confirm(
        f"Prepare {RUNTIME_NAMES.get(family, family)} images on this workstation?", default=True
    ).ask():
        return
    prepare_local_images(settings, names)
    state_root = management_state(settings.storage_root)
    deployment = load_deployment(state_root, docker_settings.docker_context)
    affected = [
        (alias, recipe(alias, choice.model_id, choice.variant_id))
        for alias, choice in deployment.assignments.items()
        if choice.enabled
        and runtime_family(recipe(alias, choice.model_id, choice.variant_id)["runtime"]) == family
    ]
    for alias, preset in affected:
        if alias == "llm-general":
            docker_settings.validate_llm_context(preset["model_id"])
    if not questionary.confirm(
        f"Stream these images to offline target {docker_settings.docker_context}?", default=False
    ).ask():
        return
    docker = Docker(docker_settings)
    docker.install(settings, names)
    if not affected:
        print("Runtime images are installed; no enabled saved assignment uses this runtime.")
        return
    if not questionary.confirm(
        f"Recreate {len(affected)} enabled service(s) with the updated runtime now?",
        default=False,
    ).ask():
        print("Runtime images are installed. Existing services remain unchanged.")
        return
    states = docker.service_status()
    recreate = []
    for alias, preset in affected:
        state_name = states.get(preset["service"], ("", "", ""))[0]
        if state_name != "running":
            print(f"{alias}: assigned service is not running; skipped.")
            continue
        if docker.active_identity(alias, preset["service"]) != (
            preset["model_id"],
            preset["variant_id"],
        ):
            raise ValueError(f"{alias}: active model does not match the saved assignment")
        tag = docker.image_tag_for(preset["runtime"])
        recreate.append(
            (
                alias,
                preset,
                docker.service_container_image_id(preset["service"]),
                tag,
            )
        )
    updated = []
    current = None
    desired = snapshots(state_root, docker_settings)
    try:
        for current in recreate:
            alias, preset, _, _ = current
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
                preset["service"],
            )
            updated.append(current)
            current = None
            print(f"{alias}: runtime updated and service is healthy.")
    except (OSError, subprocess.SubprocessError, ValueError, KeyboardInterrupt) as exc:
        rollback = ([current] if current is not None else []) + list(reversed(updated))
        try:
            for alias, preset, previous_image, tag in rollback:
                repository = tag.rsplit(":", 1)[0]
                rollback_tag = (
                    f"{repository}:rollback-{previous_image.removeprefix('sha256:')[:16]}"
                )
                docker.tag_image(previous_image, rollback_tag)
                mark_unconfirmed(state_root, docker_settings.docker_context, alias)
                docker.run_with_image(
                    preset["runtime"],
                    rollback_tag,
                    "up",
                    "--pull",
                    "never",
                    "-d",
                    "--no-deps",
                    "--force-recreate",
                    "--wait",
                    "--wait-timeout",
                    "300",
                    preset["service"],
                )
                # Image rollback uses this operation's unchanged runtime options.
                record_applied(state_root, docker_settings.docker_context, {alias: desired[alias]})
                print(f"{alias}: previous runtime restored.")
        except (OSError, subprocess.SubprocessError, ValueError) as rollback_exc:
            raise RuntimeError("Runtime update and rollback failed") from rollback_exc
        if isinstance(exc, KeyboardInterrupt):
            raise
        raise RuntimeError("Runtime update failed; previous services restored") from exc
    record_applied(
        state_root,
        docker_settings.docker_context,
        {alias: desired[alias] for alias, _, _, _ in updated},
    )
