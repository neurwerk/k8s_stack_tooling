"""Display catalog and deployment information and locate workstation state."""

from __future__ import annotations

from pathlib import Path
from typing import Any

from rich.console import Console
from rich.table import Table
from rich.text import Text

from inference_runtime_manager.configuration import management_state
from inference_runtime_manager.configuration import state_root as workstation_state_root
from inference_runtime_manager.downloader.config import Settings, validate_storage
from inference_runtime_manager.downloader.errors import StorageUnavailableError
from inference_runtime_manager.installer.docker import DeploymentSettings
from inference_runtime_manager.installer.pending import pending_aliases


def table(title: str, columns: list[str], rows: list[list[str]]) -> None:
    view = Table(title=Text(title), show_lines=False)
    for column in columns:
        view.add_column(column)
    for row in rows:
        view.add_row(*(Text(cell) for cell in row))
    Console().print(view)


def storage() -> Path:
    settings = Settings()
    validate_storage(settings)
    return settings.storage_root


def state() -> Path:
    settings = Settings()
    return management_state(settings.storage_root)


def memory_label(preset: dict[str, Any]) -> str:
    vram = float(preset.get("estimated_vram_gib", 0))
    if vram == 0:
        return "CPU · system RAM only · 0 GiB VRAM"
    return f"{preset.get('device', 'GPU')} · ~{vram:g} GiB VRAM + system RAM"


def configured_storage(settings: Settings) -> bool:
    try:
        validate_storage(settings)
    except (OSError, ValueError, StorageUnavailableError):
        return False
    return True


def pending_changes() -> list[str]:
    """Read local change tracking only; an unavailable target is not a change."""
    try:
        return pending_aliases(workstation_state_root(), DeploymentSettings())
    except (OSError, ValueError):
        return []
