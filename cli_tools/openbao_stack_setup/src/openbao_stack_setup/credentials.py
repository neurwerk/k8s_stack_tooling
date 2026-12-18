"""Generate and convergently store namespace-owned internal credentials."""

from __future__ import annotations

import hashlib
import re
import secrets
from collections.abc import Callable
from dataclasses import dataclass

from openbao_stack_setup.catalog import (
    DOCLING_CALLER_PATH,
    DOCLING_DIRECT_DELIVERY,
    DOCLING_OIDC_PATH,
    DOCLING_RUNTIME_PATH,
    DOCLING_VERIFIER_PATH,
)
from openbao_stack_setup.client import JsonValue, OpenBaoClient, OpenBaoError

type Generator = Callable[[], str]

INTERNAL_PATHS: tuple[str, ...] = (
    "auth-keycloak/internal",
    "auth-keycloak-api-key-bridge/internal",
    "monitor-langfuse/internal",
    "monitor-opensearch/internal",
    "frontend-studio/internal",
    "infra-agentgateway/internal",
    "infra-postgres-auth/internal",
    "infra-postgres-operations/internal",
    "monitor-fluent-bit/internal",
    "monitor-kube-prometheus-stack/internal",
    "monitor-pii-engine/internal",
)


@dataclass(frozen=True)
class InternalResult:
    """Report internal records changed and fields added."""

    changed_paths: tuple[str, ...]
    added_fields: int


@dataclass(frozen=True)
class BootstrapPassword:
    """Describe one human password that is delivered during bootstrap."""

    key: str
    label: str
    path: str
    field: str
    definition: str = ""


BOOTSTRAP_PASSWORDS: tuple[BootstrapPassword, ...] = (
    BootstrapPassword(
        "keycloak",
        "Keycloak bootstrap administrator",
        "auth-keycloak/internal",
        "adminPassword",
    ),
    BootstrapPassword(
        "langfuse",
        "Langfuse initial administrator",
        "monitor-langfuse/internal",
        "initUserPassword",
    ),
    BootstrapPassword(
        "grafana",
        "Grafana administrator",
        "monitor-kube-prometheus-stack/internal",
        "adminPassword",
    ),
)


def plan_bootstrap_passwords(
    client: OpenBaoClient,
    *,
    definitions: tuple[BootstrapPassword, ...] | None = None,
) -> dict[str, str]:
    """Generate values only for human passwords that are absent from OpenBao."""
    planned: dict[str, str] = {}
    for password in BOOTSTRAP_PASSWORDS if definitions is None else definitions:
        current = client.read_secret(password.path)
        if current is None or password.field not in current.values:
            planned[password.key] = _random_secret()
    return planned


def reconcile_internal_credentials(
    client: OpenBaoClient,
    bootstrap_passwords: dict[str, str],
    *,
    prepare_github_pseudonym_key: bool = False,
    docling_enabled: bool = False,
    docling_mode: str = "internal",
    prepare_native_docling: bool = False,
    contextforge_admin_email: str | None = None,
    glitchtip_enabled: bool = False,
) -> InternalResult:
    """Add every missing internal field while preserving all existing values."""
    _validate_bootstrap_passwords(bootstrap_passwords)
    changed: list[str] = []
    added = 0
    if prepare_native_docling:
        native_docling = _prepare_native_docling(client, external=docling_mode == "external")
        changed.extend(native_docling.changed_paths)
        added += native_docling.added_fields

    keycloak_generators = _random_fields("dbPassword", "bridgeOidcClientSecret")
    keycloak, count = _upsert(
        client,
        "auth-keycloak/internal",
        keycloak_generators,
        _bootstrap_password_fields("auth-keycloak/internal", bootstrap_passwords),
    )
    _record_change(changed, "auth-keycloak/internal", count)
    added += count

    bridge_path = "auth-keycloak-api-key-bridge/internal"
    bridge_fixed = {"keycloakClientSecret": _required_text(keycloak, "bridgeOidcClientSecret")}
    bridge_fields = _random_fields("postgresqlPassword")
    if prepare_github_pseudonym_key:
        bridge_fields["githubPseudonymKey"] = _hex_64
    bridge, count = _upsert(
        client,
        bridge_path,
        bridge_fields,
        bridge_fixed,
        validate=_validate_github_pseudonym_key if prepare_github_pseudonym_key else None,
    )
    _record_change(changed, bridge_path, count)
    added += count

    langfuse, count = _upsert(
        client,
        "monitor-langfuse/internal",
        {
            **_random_fields(
                "salt",
                "nextauthSecret",
                "postgresqlPassword",
                "clickhousePassword",
                "redisPassword",
            ),
            "encryptionKey": _hex_64,
            "initProjectPublicKey": _langfuse_public_key,
            "initProjectSecretKey": _langfuse_secret_key,
        },
        _bootstrap_password_fields("monitor-langfuse/internal", bootstrap_passwords),
    )
    _record_change(changed, "monitor-langfuse/internal", count)
    added += count

    opensearch, count = _upsert(
        client,
        "monitor-opensearch/internal",
        {
            **_random_fields(
                "adminPassword",
                "dashboardCookieSecret",
                "dashboardPassword",
                "fluentBitPassword",
                "provisionerPassword",
                "reportReaderPassword",
                "studioPassword",
            ),
            "queryDatasourceEncryptionKey": _printable_32,
        },
    )
    _validate_opensearch_query_encryption_key(opensearch)
    _record_change(changed, "monitor-opensearch/internal", count)
    added += count

    studio, count = _upsert(
        client,
        "frontend-studio/internal",
        _random_fields("postgresqlPassword", "usageCollectorPassword", "usageReaderPassword"),
        {
            "opensearchPassword": _required_text(opensearch, "studioPassword"),
            "llmLogsPublicKey": _required_text(langfuse, "initProjectPublicKey"),
            "llmLogsSecretKey": _required_text(langfuse, "initProjectSecretKey"),
        },
    )
    _record_change(changed, "frontend-studio/internal", count)
    added += count

    remaining_records: tuple[tuple[str, dict[str, Generator], dict[str, str]], ...] = (
        (
            "monitor-fluent-bit/internal",
            {},
            {"ingestPassword": _required_text(opensearch, "fluentBitPassword")},
        ),
        (
            "monitor-kube-prometheus-stack/internal",
            {},
            {
                **_bootstrap_password_fields(
                    "monitor-kube-prometheus-stack/internal", bootstrap_passwords
                ),
                "adminUser": "admin",
            },
        ),
        (
            "monitor-pii-engine/internal",
            {"hashKey": _hex_64, "encryptionKey": _printable_32},
            {},
        ),
    )
    for path, generators, fixed in remaining_records:
        _, count = _upsert(client, path, generators, fixed)
        _record_change(changed, path, count)
        added += count

    agentgateway, count = _upsert(
        client,
        "infra-agentgateway/internal",
        _random_fields("postgresqlPassword"),
    )
    _record_change(changed, "infra-agentgateway/internal", count)
    added += count

    postgres_records = (
        (
            "infra-postgres-auth/internal",
            {"keycloakPassword": _required_text(keycloak, "dbPassword")},
        ),
        (
            "infra-postgres-operations/internal",
            {
                "agentgatewayPassword": _required_text(agentgateway, "postgresqlPassword"),
                "apiKeyBridgePassword": _required_text(bridge, "postgresqlPassword"),
                "studioPassword": _required_text(studio, "postgresqlPassword"),
                "studioUsageCollectorPassword": _required_text(studio, "usageCollectorPassword"),
                "studioUsageReaderPassword": _required_text(studio, "usageReaderPassword"),
                "langfusePassword": _required_text(langfuse, "postgresqlPassword"),
            },
        ),
    )
    for path, fixed in postgres_records:
        _, count = _upsert(client, path, _random_fields("adminPassword"), fixed)
        _record_change(changed, path, count)
        added += count
    if docling_enabled and docling_mode == "internal" and not prepare_native_docling:
        docling, count = _upsert(client, "docling/internal", _random_fields("apiKey"))
        api_key = _docling_api_key(docling)
        _record_change(changed, "docling/internal", count)
        added += count
        path = DOCLING_DIRECT_DELIVERY.path
        _, count = _upsert(client, path, {}, {DOCLING_DIRECT_DELIVERY.property: api_key})
        _record_change(changed, path, count)
        added += count
    for result in (
        _reconcile_contextforge(client, contextforge_admin_email),
        _reconcile_glitchtip(client, enabled=glitchtip_enabled),
    ):
        changed = list(dict.fromkeys((*changed, *result.changed_paths)))
        added += result.added_fields
    return InternalResult(tuple(changed), added)


def _reconcile_glitchtip(client: OpenBaoClient, *, enabled: bool) -> InternalResult:
    if not enabled:
        return InternalResult((), 0)
    changed: list[str] = []
    added = 0
    password = _glitchtip_database_password(client)
    for path, generators, fixed in (
        ("glitchtip/internal", _random_fields("secretKey"), {"databasePassword": password}),
        ("infra-postgres-operations/internal", {}, {"glitchtipPassword": password}),
        (
            "glitchtip/adapter",
            _random_fields("opensearchPassword"),
            {"opensearchUsername": "glitchtip-adapter"},
        ),
    ):
        values, count = _upsert(client, path, generators, fixed)
        for field in generators:
            value = _required_text(values, field)
            if not value.strip() or any(ord(char) < 32 or ord(char) == 127 for char in value):
                raise OpenBaoError("GlitchTip internal credential is invalid; refusing replacement")
        _record_change(changed, path, count)
        added += count
    for path, fields in (
        ("glitchtip/adapter", ("dsn",)),
        ("glitchtip/external", ("smtpUsername", "smtpPassword")),
        ("glitchtip/owner", ("email", "password")),
    ):
        _, count = _upsert(client, path, dict.fromkeys(fields, lambda: ""))
        _record_change(changed, path, count)
        added += count
    return InternalResult(tuple(changed), added)


def _glitchtip_database_password(client: OpenBaoClient) -> str:
    """Preserve either existing copy and reject conflicts before changing either record."""
    copies = []
    for path, field in (
        ("glitchtip/internal", "databasePassword"),
        ("infra-postgres-operations/internal", "glitchtipPassword"),
    ):
        current = client.read_secret(path)
        if current is not None and field in current.values:
            value = _required_text(current.values, field)
            if not value.strip() or any(ord(char) < 32 or ord(char) == 127 for char in value):
                raise OpenBaoError("GlitchTip database credential is invalid; refusing replacement")
            copies.append(value)
    if len(set(copies)) > 1:
        raise OpenBaoError("GlitchTip database credential copies conflict; refusing replacement")
    return copies[0] if copies else _random_secret()


def _reconcile_contextforge(client: OpenBaoClient, admin_email: str | None) -> InternalResult:
    if admin_email is None:
        return InternalResult((), 0)
    fields = _random_fields(
        "postgresqlPassword",
        "jwtSecretKey",
        "authEncryptionSecret",
        "platformAdminPassword",
        "defaultUserPassword",
    )
    current = client.read_secret("contextforge/internal")
    for field in fields:
        if current is not None and field in current.values:
            value = _required_text(current.values, field)
            if not value.strip() or "\r" in value or "\n" in value:
                raise OpenBaoError("ContextForge credential is invalid; refusing to replace it")
    values, added = _upsert(
        client, "contextforge/internal", fields, {"platformAdminEmail": admin_email}
    )
    changed = ["contextforge/internal"] if added else []
    path = "infra-postgres-operations/internal"
    _, count = _upsert(
        client, path, {}, {"contextforgePassword": _required_text(values, "postgresqlPassword")}
    )
    _record_change(changed, path, count)
    return InternalResult(tuple(changed), added + count)


def _docling_api_key(values: dict[str, JsonValue], field: str = "apiKey") -> str:
    """Validate the stored service key without changing it."""
    value = _required_text(values, field)
    if not value.strip() or "\r" in value or "\n" in value:
        raise OpenBaoError("Docling API key is invalid; refusing to replace it")
    return value


def _prepare_native_docling(client: OpenBaoClient, *, external: bool) -> InternalResult:
    """Stage native gateway credentials using the selected Serve's existing key."""
    direct_path = DOCLING_DIRECT_DELIVERY.path
    direct_field = DOCLING_DIRECT_DELIVERY.property
    canonical_path, canonical_field = (
        (direct_path, direct_field) if external else ("docling/internal", "apiKey")
    )
    canonical = client.read_secret(canonical_path)
    if canonical is None or canonical_field not in canonical.values:
        raise OpenBaoError(
            f"Existing Docling API key is required at {canonical_path}/{canonical_field} "
            "before native gateway preparation"
        )
    api_key = _docling_api_key(canonical.values, canonical_field)
    direct = () if external else ((direct_path, direct_field, api_key),)
    paths = (
        *(path for path, _, _ in direct),
        DOCLING_RUNTIME_PATH,
        DOCLING_CALLER_PATH,
        DOCLING_VERIFIER_PATH,
        DOCLING_OIDC_PATH,
    )
    records = {path: client.read_secret(path) for path in paths}
    values = {path: dict(record.values) if record else {} for path, record in records.items()}
    caller_fields = values[DOCLING_CALLER_PATH]
    verifier_fields = values[DOCLING_VERIFIER_PATH]
    if "sha256" in verifier_fields and "callerKey" not in caller_fields:
        raise OpenBaoError("Docling gateway verifier exists without its caller key")
    caller = _docling_gateway_secret(caller_fields, "callerKey")
    oidc = _docling_gateway_secret(values[DOCLING_OIDC_PATH], "clientSecret")
    if len({api_key, caller, oidc}) != 3:
        raise OpenBaoError("Docling gateway credentials must be distinct from the runtime key")
    fields = (
        *direct,
        (DOCLING_RUNTIME_PATH, "apiKey", api_key),
        (DOCLING_CALLER_PATH, "callerKey", caller),
        (DOCLING_VERIFIER_PATH, "sha256", hashlib.sha256(caller.encode("utf-8")).hexdigest()),
        (DOCLING_OIDC_PATH, "clientSecret", oidc),
    )
    pending = []
    for path, field, value in fields:
        row = values[path]
        if field not in row:
            row[field] = value
            pending.append(path)
        elif row[field] != value:
            raise OpenBaoError(f"Native Docling credential conflicts at {path}/{field}")
    versions = {path: record.version if record else 0 for path, record in records.items()}
    versions[canonical_path] = canonical.version
    for path in pending:
        client.write_secret(path, values[path], versions[path])
        versions[path] += 1
    for path, version in versions.items():
        record = client.read_secret(path)
        if (record.version if record else 0) != version:
            raise OpenBaoError(
                "Native Docling records changed during preparation; verify before retry"
            )
    return InternalResult(tuple(pending), len(pending))


def _docling_gateway_secret(values: dict[str, JsonValue], field: str) -> str:
    if field not in values:
        return _random_secret()
    value = values[field]
    if not isinstance(value, str) or not re.fullmatch(r"[A-Za-z0-9_-]{43}", value):
        raise OpenBaoError(f"Existing Docling gateway {field} is invalid; refusing replacement")
    return value


def _validate_github_pseudonym_key(values: dict[str, JsonValue]) -> None:
    value = values["githubPseudonymKey"]
    if not isinstance(value, str) or not re.fullmatch(r"[0-9a-fA-F]{64}", value):
        raise OpenBaoError("Invalid githubPseudonymKey; expected exactly 64 hex characters")


def _validate_opensearch_query_encryption_key(values: dict[str, JsonValue]) -> None:
    value = _required_text(values, "queryDatasourceEncryptionKey")
    if len(value) != 32:
        raise OpenBaoError("OpenSearch query data-source encryption key must be 32 characters")


def _validate_bootstrap_passwords(passwords: dict[str, str]) -> None:
    known = {password.key for password in BOOTSTRAP_PASSWORDS}
    if not set(passwords).issubset(known) or any(not value for value in passwords.values()):
        raise OpenBaoError("Bootstrap passwords are invalid")


def _bootstrap_password_fields(path: str, passwords: dict[str, str]) -> dict[str, str]:
    return {
        password.field: passwords[password.key]
        for password in BOOTSTRAP_PASSWORDS
        if password.path == path and password.key in passwords
    }


def _upsert(
    client: OpenBaoClient,
    path: str,
    generators: dict[str, Generator],
    fixed: dict[str, str] | None = None,
    *,
    validate: Callable[[dict[str, JsonValue]], None] | None = None,
) -> tuple[dict[str, JsonValue], int]:
    current = client.read_secret(path)
    values = dict(current.values) if current else {}
    added = 0
    for name, generator in generators.items():
        if name not in values:
            values[name] = generator()
            added += 1
    for name, value in (fixed or {}).items():
        if name in values:
            if values[name] != value:
                raise OpenBaoError(f"Internal credential mismatch at {path}/{name}")
            continue
        values[name] = value
        added += 1
    if validate is not None:
        validate(values)
    if added:
        client.write_secret(path, values, current.version if current else 0)
    return values, added


def _random_fields(*names: str) -> dict[str, Generator]:
    return dict.fromkeys(names, _random_secret)


def _random_secret() -> str:
    return secrets.token_urlsafe(32)


def _hex_64() -> str:
    return secrets.token_hex(32)


def _printable_32() -> str:
    return secrets.token_urlsafe(24)


def _langfuse_public_key() -> str:
    return f"lf_pk_{secrets.token_urlsafe(32)}"


def _langfuse_secret_key() -> str:
    return f"lf_sk_{secrets.token_urlsafe(32)}"


def _required_text(values: dict[str, JsonValue], name: str) -> str:
    value = values.get(name)
    if not isinstance(value, str) or not value:
        raise OpenBaoError(f"Internal credential field {name} is not a nonblank string")
    return value


def _record_change(changed: list[str], path: str, count: int) -> None:
    if count and path not in changed:
        changed.append(path)
