"""Configure workstation profiles, service settings and LLM memory limits."""

from __future__ import annotations

import subprocess
from pathlib import Path

import questionary

from inference_runtime_manager.configuration import (
    RuntimeConfig,
    WorkstationConfig,
    config_path,
    load_workstation_config,
    save_workstation_config,
)
from inference_runtime_manager.configuration import state_root as workstation_state_root
from inference_runtime_manager.downloader.catalog import load_catalog
from inference_runtime_manager.downloader.config import Settings
from inference_runtime_manager.installer.assignments import (
    deployment_services,
    load_deployment,
    recipe,
)
from inference_runtime_manager.installer.docker import (
    DeploymentSettings,
    Docker,
)
from inference_runtime_manager.installer.pending import (
    mark_unconfirmed,
    record_applied,
    remember_before_edit,
    snapshots,
)
from inference_runtime_manager.installer.upload import provision
from inference_runtime_manager.menu_support import pending_changes, state, storage, table

TARGET_CONTEXT_PLACEHOLDER = "ai-server"
STORAGE_ROOT_PLACEHOLDER = "/Volumes/ExternalDrive/inference-runtime-manager"


def configured_environment() -> tuple[Settings, DeploymentSettings] | None:
    """Open first-run configuration when required workstation choices are missing."""
    try:
        return Settings(), DeploymentSettings()
    except ValueError:
        print("Complete the workstation configuration before continuing.")
        configuration_menu()
    try:
        return Settings(), DeploymentSettings()
    except ValueError:
        print("Configuration is incomplete; returning to the main menu.")
        return None


def configuration_menu() -> None:
    while True:
        configured = load_workstation_config()
        try:
            settings = Settings()
        except ValueError:
            settings = None
        try:
            deployment = DeploymentSettings()
        except ValueError:
            deployment = None
        storage_root = configured.storage_root or (
            settings.storage_root if settings is not None else None
        )
        hf_home = configured.hf_home or (settings.hf_home if settings is not None else None)
        build_context = configured.build_docker_context or (
            settings.build_docker_context if settings is not None else "desktop-linux"
        )
        target_context = configured.docker_context or (
            deployment.docker_context if deployment is not None else None
        )
        table(
            "Setup",
            ["Setting", "Value"],
            [
                ["Target Docker context", target_context or "Not configured"],
                ["Model staging storage", str(storage_root or "Not configured")],
                ["Hugging Face home", str(hf_home or "Not configured")],
                ["Workstation Docker context", build_context],
                ["Local configuration", str(config_path())],
            ],
        )
        action = questionary.select(
            "Setup",
            choices=[
                questionary.Choice("Select model staging storage", value="storage"),
                questionary.Choice("Storage status", value="storage-status"),
                questionary.Choice("Set target Docker context", value="target"),
                questionary.Choice("Set workstation Docker context", value="build"),
                questionary.Choice("Runtime options", value="runtime"),
                questionary.Choice("Hugging Face login", value="login"),
                questionary.Choice("Back", value="back"),
            ],
        ).ask()
        if action in (None, "back"):
            return
        if action in {"login", "storage-status"}:
            from inference_runtime_manager.downloader.main import main as downloads

            downloads("authentication" if action == "login" else "storage_status")
            continue
        if action == "runtime":
            load_deployment(workstation_state_root(), DeploymentSettings().docker_context)
            runtime_configuration()
            continue
        if action == "storage":
            value = questionary.path(
                "Model staging directory:",
                default=str(storage_root or ""),
                placeholder=STORAGE_ROOT_PLACEHOLDER if storage_root is None else None,
            ).ask()
            if value is None:
                continue
            path = Path(value).expanduser()
            if not path.is_dir():
                print("Select an existing mounted directory.")
                continue
            configured.storage_root = path
            configured.hf_home = path / "huggingface"
        elif action == "target":
            value = questionary.text(
                "Target Docker context:",
                default=target_context or "",
                placeholder=TARGET_CONTEXT_PLACEHOLDER if target_context is None else None,
            ).ask()
            if not value:
                continue
            configured.docker_context = value.strip()
        elif action == "build":
            value = questionary.text("Workstation Docker context:", default=build_context).ask()
            if not value:
                continue
            configured.build_docker_context = value.strip()
        save_workstation_config(WorkstationConfig.model_validate(configured.model_dump()))
        print("Configuration saved.")


def llm_settings_rows(
    settings: DeploymentSettings, model_id: str, command: list[str] | None
) -> list[list[str]]:
    model = load_catalog().model(model_id)

    def running_value(flag: str, default: str) -> str:
        if command is None:
            return "Not running / unavailable"
        try:
            return command[command.index(flag) + 1] if flag in command else default
        except IndexError:
            return "Unknown"

    return [
        ["Configured context tokens", str(settings.llm_context_tokens)],
        ["Running context tokens (launch setting)", running_value("--ctx-size", "Model default")],
        [
            f"Model context limit ({model.display_name}; catalog)",
            str(model.metadata.context_length or "Unknown"),
        ],
        ["Configured KV cache (K and V)", settings.llm_kv_cache_type],
        ["Running K cache", running_value("--cache-type-k", "f16")],
        ["Running V cache", running_value("--cache-type-v", "f16")],
    ]


def llm_configuration() -> None:
    configured = load_workstation_config()
    settings = DeploymentSettings()
    root = workstation_state_root()
    previous = snapshots(root, settings)
    deployment = load_deployment(root, settings.docker_context)
    preset = deployment_services(root)["llm-general"]
    model = load_catalog().model(preset["model_id"])
    command = None
    docker = Docker(settings)
    try:
        if docker.service_status().get(preset["service"], ("", "", ""))[0] == "running":
            command = docker.service_command(preset["service"])
    except (OSError, subprocess.SubprocessError, ValueError):
        pass
    table(
        "LLM context and cache",
        ["Setting", "Value"],
        llm_settings_rows(settings, model.id, command),
    )
    print("Context tokens cover the prompt, conversation history and generated reply together.")
    print("The catalog limit describes the model; usable context also depends on available memory.")
    action = questionary.select(
        "LLM runtime option",
        choices=[
            questionary.Choice("Context size (tokens)", value="context"),
            questionary.Choice("KV-cache precision (K and V)", value="cache"),
            questionary.Choice("Back", value="back"),
        ],
    ).ask()
    if action in (None, "back"):
        return
    if action == "context":
        limit = model.metadata.context_length
        if limit is None:
            print("This model has no reviewed context limit in the catalog.")
            return
        value = questionary.text(
            f"Context tokens (256–{limit}):",
            default=str(settings.llm_context_tokens),
            validate=lambda text: (
                True
                if text.isascii() and text.isdigit() and 256 <= int(text) <= limit
                else f"Enter a whole number between 256 and {limit}."
            ),
        ).ask()
        if value is None:
            return
        configured.runtime.llm_context_tokens = int(value)
    else:
        cache = questionary.select(
            "KV-cache precision",
            choices=[
                questionary.Choice(
                    "F16 — unquantized 16-bit cache; most memory (default)", value="f16"
                ),
                questionary.Choice(
                    "Q8_0 — about half the cache memory; small quality tradeoff", value="q8_0"
                ),
                questionary.Choice("Q4_0 — about a quarter; larger quality tradeoff", value="q4_0"),
            ],
            default=settings.llm_kv_cache_type,
        ).ask()
        if cache is None:
            return
        configured.runtime.llm_kv_cache_type = cache
    validated = WorkstationConfig.model_validate(configured.model_dump())
    effective = settings.model_copy(update=validated.runtime.model_dump(exclude_none=True))
    effective.validate_llm_context(model.id)
    remember_before_edit(root, settings, ["llm-general"])
    save_workstation_config(validated)
    print("LLM settings saved. Quantized K/V caches enable llama.cpp Flash Attention.")
    choice = deployment.assignments.get("llm-general")
    if choice is not None and choice.enabled and "llm-general" in pending_changes():
        if questionary.confirm(
            "Apply LLM settings now? This restarts llm-general and interrupts its requests.",
            default=False,
        ).ask():
            try:
                provision(
                    Docker(DeploymentSettings()), Settings().storage_root, root, ["llm-general"]
                )
            except BaseException:
                if command is not None:
                    mark_unconfirmed(root, settings.docker_context, "llm-general")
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
                    record_applied(
                        root, settings.docker_context, {"llm-general": previous["llm-general"]}
                    )
                raise
        else:
            print("Choose Apply saved changes at the bottom of the main menu when ready.")
    elif choice is None or not choice.enabled:
        print(
            "These settings will apply when you activate the LLM through Choose and configure a model."
        )


def runtime_configuration() -> None:
    configured = load_workstation_config()
    settings = DeploymentSettings()
    options = {
        "docling_max_pages": ("Docling Serve maximum document pages", "docling-standard"),
        "ner_german_dtype": ("German NER precision", "ner-german"),
        "ner_english_dtype": ("English NER precision", "ner-english"),
        "ner_multilingual_dtype": ("Multilingual GLiNER precision", "ner-multilingual"),
        "vllm_granite_gpu_memory_utilization": ("Docling GPU memory fraction", "vlm-documents"),
        "vllm_granite_max_num_seqs": ("Docling VLM concurrency", "vlm-documents"),
        "olmocr_gpu_layers": ("olmOCR GPU layers", "vlm-images"),
        "olmocr_context_tokens": ("olmOCR context tokens", "vlm-images"),
        "gliner_threshold": ("GLiNER confidence threshold", "gliner"),
        "gliner_labels": (
            "Urchade GLiNER entity labels (Nobody and Tarn use fixed labels)",
            "gliner",
        ),
    }
    table(
        "Runtime settings",
        ["Setting", "Effective value"],
        [[label, str(getattr(settings, name))] for name, (label, _) in options.items()],
    )
    print("FP16 uses less memory; verify recognition quality after changing precision.")
    print("The GPU fraction is a vLLM allocation target, not a hard memory limit.")
    name = questionary.select(
        "Change a runtime setting",
        choices=[questionary.Choice("LLM context tokens and KV cache", value="llm")]
        + [questionary.Choice(label, value=name) for name, (label, _) in options.items()]
        + [questionary.Choice("Back", value="back")],
    ).ask()
    if name in (None, "back"):
        return
    if name == "llm":
        llm_configuration()
        return
    if name.endswith("dtype"):
        value = questionary.select(
            options[name][0],
            choices=[
                questionary.Choice("FP16 — recommended after target-GPU checks", value="float16"),
                questionary.Choice("FP32 — conservative default", value="float32"),
            ],
            default=getattr(settings, name),
        ).ask()
    elif name == "docling_max_pages":
        value = questionary.text(
            "Maximum pages per document (positive integer; default 250):",
            default=str(settings.docling_max_pages),
            validate=lambda text: (
                True
                if text.isascii() and text.isdigit() and int(text) >= 1
                else "Enter a positive whole number."
            ),
        ).ask()
    elif name == "vllm_granite_max_num_seqs":
        value = questionary.text(
            "Maximum active page requests (positive integer; GPU memory budget is separate):",
            default=str(settings.vllm_granite_max_num_seqs),
            validate=lambda text: (
                True
                if text.isascii() and text.isdigit() and int(text) >= 1
                else "Enter a positive whole number."
            ),
        ).ask()
    elif name == "olmocr_context_tokens":
        value = questionary.text(
            "olmOCR context tokens (256–128000; includes image, prompt and output tokens):",
            default=str(settings.olmocr_context_tokens),
        ).ask()
    elif name == "olmocr_gpu_layers":
        value = questionary.text(
            "olmOCR GPU layers (0–999; 0 uses CPU layers, 999 offloads all layers):",
            default=str(settings.olmocr_gpu_layers),
        ).ask()
    elif name == "gliner_labels":
        value = questionary.text(
            "GLiNER labels (comma separated, at most 25):",
            default=", ".join(settings.gliner_labels),
        ).ask()
        if value is not None:
            value = [label.strip() for label in value.split(",")]
    elif name == "gliner_threshold":
        value = questionary.text(
            "GLiNER confidence threshold (0 < value < 1):",
            default=str(settings.gliner_threshold),
        ).ask()
    else:
        value = questionary.text(
            "GPU memory fraction (0 < value <= 1; recommended starting point: 0.18):",
            default=str(getattr(settings, name)),
        ).ask()
    if value is None:
        return
    root = state()
    previous = snapshots(root, settings)
    draft = configured.runtime.model_dump()
    draft[name] = value
    configured.runtime = RuntimeConfig.model_validate(draft)
    remember_before_edit(root, settings)
    save_workstation_config(configured)
    print("Runtime setting saved. Only services using this setting need a restart.")
    alias = options[name][1]
    assignments = load_deployment(root, settings.docker_context).assignments
    targets = (
        [alias]
        if alias != "gliner"
        else [
            name
            for name, assignment in assignments.items()
            if assignment.runtime in {"gliner", "gliner-cpu"} and assignment.enabled
        ]
    )
    pending = pending_changes()
    targets = [name for name in targets if name in pending and assignments[name].enabled]
    if not targets:
        print("No enabled service needs this change; saved settings apply on activation.")
        return
    if not questionary.confirm(f"Apply {alias} now (brief downtime)?", default=False).ask():
        print("Choose Apply saved changes at the bottom of the main menu when ready.")
        return
    model_root = storage()
    try:
        provision(Docker(DeploymentSettings()), model_root, root, targets)
    except BaseException:
        for target in targets:
            assignment = assignments[target]
            preset = recipe(target, assignment.model_id, assignment.variant_id)
            mark_unconfirmed(root, settings.docker_context, target)
            Docker(settings).run(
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
            record_applied(root, settings.docker_context, {target: previous[target]})
        print("Previous runtime restored; saved changes remain pending.")
        raise
