"""Describe prompted provider credentials and their OpenBao records."""

from __future__ import annotations

from dataclasses import dataclass

from openbao_stack_setup.catalog import (
    NATIVE_RUNTIME_DELIVERIES,
    SMTP_REPLICA,
    TAILSCALE_OAUTH_FIELDS,
    TAILSCALE_OAUTH_PATH,
)
from openbao_stack_setup.client import JsonValue, OpenBaoClient, OpenBaoError


@dataclass(frozen=True)
class Provider:
    """Map one CLI credential name to exact namespace-local KV v2 records."""

    name: str
    paths: tuple[str, ...]
    fields: tuple[str, ...]


PROVIDERS: dict[str, Provider] = {
    "openrouter": Provider("openrouter", ("infra-agentgateway/external",), ("openrouterApiKey",)),
    "deepseek": Provider("deepseek", ("infra-agentgateway/external",), ("deepseekApiKey",)),
    "brave": Provider("brave", ("infra-agentgateway/external",), ("braveApiKey",)),
    "route53": Provider(
        "route53", ("infra-cert-manager/external",), ("accessKeyId", "secretAccessKey")
    ),
}

SMTP = Provider(
    "smtp",
    (SMTP_REPLICA.source_path, *SMTP_REPLICA.destination_paths),
    SMTP_REPLICA.fields,
)
ACTIVE_DIRECTORY = Provider(
    "active-directory",
    ("auth-keycloak/external",),
    ("activeDirectoryBindDn", "activeDirectoryBindCredential"),
)
NATIVE_RUNTIME_PROVIDERS = {
    f"{runtime}-runtime": delivery for runtime, delivery in NATIVE_RUNTIME_DELIVERIES.items()
}
MANAGED_CREDENTIALS: dict[str, Provider] = {
    **PROVIDERS,
    "ovh": Provider("ovh", ("infra-agentgateway/external",), ("ovhApiKey",)),
    "tailscale-oauth": Provider("tailscale-oauth", (TAILSCALE_OAUTH_PATH,), TAILSCALE_OAUTH_FIELDS),
    "glitchtip-smtp": Provider(
        "glitchtip-smtp", ("glitchtip/external",), ("smtpUsername", "smtpPassword")
    ),
    "glitchtip-owner": Provider("glitchtip-owner", ("glitchtip/owner",), ("email", "password")),
    "smtp": SMTP,
    "active-directory": ACTIVE_DIRECTORY,
    "image-inspection": Provider(
        "image-inspection", ("monitor-agentgateway-extproc/external",), ("apiKey",)
    ),
    **{
        name: Provider(name, (delivery.path,), (delivery.property,))
        for name, delivery in NATIVE_RUNTIME_PROVIDERS.items()
    },
}


def managed_credential_paths(
    *, tailscale_enabled: bool = False, native_runtimes: frozenset[str] = frozenset()
) -> tuple[str, ...]:
    """Select routine operator paths without granting unselected runtime access."""
    return tuple(
        path
        for name, provider in MANAGED_CREDENTIALS.items()
        if name != "tailscale-oauth" or tailscale_enabled
        if name not in NATIVE_RUNTIME_PROVIDERS or name.removesuffix("-runtime") in native_runtimes
        for path in provider.paths
    )


def update_provider(client: OpenBaoClient, provider: Provider, values: dict[str, str]) -> None:
    """CAS-update all credential records while preserving sibling values."""
    if set(values) != set(provider.fields) or any(not value.strip() for value in values.values()):
        raise OpenBaoError("Provider credentials are incomplete")
    if provider.name == "tailscale-oauth" and any(
        len(value) > 16384
        or any(ord(character) < 32 or ord(character) == 127 for character in value)
        for value in values.values()
    ):
        raise OpenBaoError("Invalid Tailscale OAuth credentials; values are hidden")
    if provider.name.startswith("glitchtip-") and any(
        any(ord(char) < 32 or ord(char) == 127 for char in value) for value in values.values()
    ):
        raise OpenBaoError("GlitchTip credentials contain invalid control characters")
    delivery = NATIVE_RUNTIME_PROVIDERS.get(provider.name)
    if delivery is not None:
        _preserve_runtime_key(client, delivery.path, delivery.property, values[delivery.property])
        return
    for path in provider.paths:
        current = client.read_secret(path)
        merged: dict[str, JsonValue] = dict(current.values) if current else {}
        merged.update(values)
        client.write_secret(path, merged, current.version if current else 0)


def _preserve_runtime_key(client: OpenBaoClient, path: str, field: str, key: str) -> None:
    label = "Whisper runtime" if path == NATIVE_RUNTIME_DELIVERIES["whisper"].path else path
    if len(key) > 16384 or any(ord(char) < 32 or ord(char) > 126 for char in key):
        raise OpenBaoError(f"Invalid {label} key; value hidden")
    current = client.read_secret(path)
    if current is not None and field in current.values:
        if current.values[field] != key:
            raise OpenBaoError(f"{label} key conflicts with the stored copy")
        return
    fields = dict(current.values) if current else {}
    fields[field] = key
    client.write_secret(path, fields, current.version if current else 0)
