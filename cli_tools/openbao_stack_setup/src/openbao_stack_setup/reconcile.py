"""Apply versioned, catalog-only OpenBao reconciliation."""

from __future__ import annotations

from dataclasses import dataclass, replace
from importlib.metadata import version as distribution_version

from openbao_stack_setup.access import (
    AccessPlan,
    AccessReader,
    load_access,
    plan_access,
)
from openbao_stack_setup.catalog import (
    ACTIVE_DIRECTORY_FIELDS,
    CONTEXTFORGE_PROVIDER_APPS_PATH,
    DOCLING_NAMESPACES,
    RECONCILIATION_STATE_PATH,
    ROLE_NAMESPACES,
    SMTP_REPLICA,
    contextforge_oauth_policy,
    namespace_policy,
    secret_operator_policy,
)
from openbao_stack_setup.client import JsonValue, OpenBaoClient, OpenBaoError, SecretRecord
from openbao_stack_setup.credentials import (
    BOOTSTRAP_PASSWORDS,
    reconcile_internal_credentials,
)
from openbao_stack_setup.providers import managed_credential_paths
from openbao_stack_setup.rejection_debug import reconcile_rejection_debug

STATE_SCHEMA_VERSION = 1
CURRENT_RECONCILIATION_VERSION = 4
LIBRECHAT_PRESERVATION_PATHS = (
    "frontend-librechat/internal",
    "frontend-librechat/external",
    "auth-keycloak/internal",
    "infra-postgres-operations/internal",
    "addons/librechat/runtime",
    "addons/librechat/database",
    "addons/librechat/oidc",
    "addons/librechat/external/speech",
)
# Optional additive catalogs are selected on every run, including at schema 4.


@dataclass(frozen=True)
class ReconciliationIdentity:
    """Bind persisted reconciliation state to one selected cluster."""

    client: str
    cluster_id: str
    namespace_uid: str


@dataclass(frozen=True)
class ReconciliationReport:
    """Summarize a reconciliation without exposing secret values."""

    previous_version: int
    applied_version: int
    replicated_records: int
    internal_records_changed: int
    internal_fields_added: int


@dataclass(frozen=True)
class _State:
    identity: ReconciliationIdentity
    applied_version: int
    record_version: int


def reconcile_openbao(
    client: OpenBaoClient,
    identity: ReconciliationIdentity,
    bootstrap_passwords: dict[str, str] | None = None,
    *,
    prepare_github_pseudonym_key: bool = False,
    docling_enabled: bool = False,
    docling_mode: str = "internal",
    contextforge_admin_email: str | None = None,
    rejection_debug_enabled: bool = False,
    tailscale_enabled: bool = False,
    glitchtip_enabled: bool = False,
    prepare_native_docling: bool = False,
    native_runtimes: frozenset[str] = frozenset(),
    monitoring_hosts: tuple[str, ...] = (),
) -> ReconciliationReport:
    """Converge the reviewed catalog and persist its cluster-bound schema version."""
    if docling_mode not in ("internal", "external") or (
        prepare_native_docling and not docling_enabled
    ):
        raise OpenBaoError("Native gateway preparation needs selected internal or external Docling")
    passwords = bootstrap_passwords or {}
    client.ensure_kv_v2_mount()
    record = client.read_secret(RECONCILIATION_STATE_PATH)
    state = _load_state(record, identity, client=client)
    _require_bootstrap_passwords(client, passwords)
    if state.applied_version > CURRENT_RECONCILIATION_VERSION:
        raise OpenBaoError("OpenBao reconciliation state is newer than this stack-setup version")
    namespaces = ROLE_NAMESPACES
    namespaces += ("tailscale",) if tailscale_enabled else ()
    namespaces += DOCLING_NAMESPACES if docling_enabled else ()
    namespaces += ("contextforge",) if contextforge_admin_email is not None else ()
    namespaces += ("glitchtip",) if glitchtip_enabled else ()
    client.ensure_kubernetes_auth()
    client.configure_kubernetes_auth()
    if not tailscale_enabled:
        # Role removal alone leaves issued tokens usable. Policies are evaluated
        # at request time, so remove their read grant before disabling new logins.
        client.delete_policy("tailscale")
        client.delete_kubernetes_role("tailscale")
    for namespace in namespaces:
        client.write_policy(namespace, namespace_policy(namespace))
        client.write_kubernetes_role(namespace)
    if glitchtip_enabled:
        client.write_policy(
            "monitor-opensearch",
            namespace_policy("monitor-opensearch")
            + '\npath "secret/data/glitchtip/adapter" { capabilities = ["read"] }\n'
            'path "secret/metadata/glitchtip/adapter" { capabilities = ["read"] }\n',
        )
    if contextforge_admin_email is not None:
        client.write_policy("contextforge-oauth", contextforge_oauth_policy())
    client.write_policy(
        "secret-operator",
        secret_operator_policy(
            managed_credential_paths(
                tailscale_enabled=tailscale_enabled,
                native_runtimes=native_runtimes,
            )
            + ((CONTEXTFORGE_PROVIDER_APPS_PATH,) if contextforge_admin_email is not None else ())
            + (("glitchtip/adapter",) if glitchtip_enabled else ()),
            monitoring_hosts=monitoring_hosts,
        ),
    )
    client._write(
        "auth/kubernetes/role/secret-operator",
        {
            "bound_service_account_names": ["secret-operator"],
            "bound_service_account_namespaces": ["infra-openbao"],
            "audience": "openbao",
            "token_policies": ["secret-operator"],
            "token_ttl": "10m",
            "token_max_ttl": "10m",
        },
    )
    replicated = _reconcile_replica(client)
    internal = reconcile_internal_credentials(
        client,
        passwords,
        prepare_github_pseudonym_key=prepare_github_pseudonym_key,
        docling_enabled=docling_enabled,
        docling_mode=docling_mode,
        prepare_native_docling=prepare_native_docling,
        contextforge_admin_email=contextforge_admin_email,
        glitchtip_enabled=glitchtip_enabled,
    )
    debug = reconcile_rejection_debug(client, enabled=rejection_debug_enabled)

    if state.applied_version < CURRENT_RECONCILIATION_VERSION or (
        record is not None and "librechatPreserved" in record.values
    ):
        values = {**(record.values if record else {}), **_state_values(identity)}
        values.pop("librechatPreserved", None)
        client.write_secret(
            RECONCILIATION_STATE_PATH,
            values,
            state.record_version,
        )
    return ReconciliationReport(
        state.applied_version,
        CURRENT_RECONCILIATION_VERSION,
        replicated,
        len(set(internal.changed_paths) | set(debug.changed_paths)),
        internal.added_fields + debug.added_fields,
    )


def _load_state(
    record: SecretRecord | None,
    expected_identity: ReconciliationIdentity,
    *,
    preserving_librechat: bool = False,
    client: OpenBaoClient | None = None,
) -> _State:
    if record is None:
        return _State(expected_identity, 0, 0)
    values = record.values
    expected_keys = {
        "schemaVersion",
        "appliedVersion",
        "client",
        "clusterId",
        "namespaceUid",
        "packageVersion",
    }
    optional = {"access", "librechatPreserved"}
    if not expected_keys <= set(values) or set(values) - expected_keys - optional:
        raise OpenBaoError("OpenBao reconciliation state has an invalid schema")
    if "access" in values:
        if values["access"] is None:
            raise OpenBaoError("OpenBao reconciliation access state is invalid")
        load_access(values["access"])
    schema_version = values["schemaVersion"]
    applied_version = values["appliedVersion"]
    package_version = values["packageVersion"]
    if (
        type(schema_version) is not int
        or schema_version != STATE_SCHEMA_VERSION
        or type(applied_version) is not int
        or applied_version < 0
        or not isinstance(package_version, str)
        or not package_version
    ):
        raise OpenBaoError("OpenBao reconciliation state has invalid values")
    identity = ReconciliationIdentity(
        _required_state_text(values, "client"),
        _required_state_text(values, "clusterId"),
        _required_state_text(values, "namespaceUid"),
    )
    if identity != expected_identity:
        raise OpenBaoError("OpenBao reconciliation state does not belong to the selected cluster")
    if "librechatPreserved" in values:
        _check_librechat_evidence(
            values["librechatPreserved"], None if preserving_librechat else client
        )
        if not preserving_librechat and client is None:
            raise OpenBaoError("LibreChat preservation evidence requires live record verification")
    if applied_version == 2 and not preserving_librechat and not values.get("librechatPreserved"):
        raise OpenBaoError(
            "Retired add-on reconciliation state is unsupported; no migration is provided"
        )
    return _State(identity, applied_version, record.version)


def _check_librechat_evidence(evidence: JsonValue, client: OpenBaoClient | None) -> None:
    if not isinstance(evidence, dict) or set(evidence) != set(LIBRECHAT_PRESERVATION_PATHS):
        raise OpenBaoError("OpenBao LibreChat preservation evidence is invalid")
    optional = {"frontend-librechat/external", "addons/librechat/external/speech"}
    for path, version in evidence.items():
        if type(version) is not int or version < (0 if path in optional else 1):
            raise OpenBaoError("OpenBao LibreChat preservation evidence is invalid")
        if client is not None:
            current = client.read_secret(path)
            if (current.version if current else 0) != version:
                raise OpenBaoError("LibreChat preservation evidence is stale; repeat preservation")


def plan_reconciliation_access(
    client: OpenBaoClient,
    identity: ReconciliationIdentity,
    readers: tuple[AccessReader, ...],
) -> AccessPlan:
    """Validate cluster identity and remember reader ownership before grant changes."""
    record = client.read_secret(RECONCILIATION_STATE_PATH)
    state = _load_state(record, identity, client=client)
    if state.applied_version > CURRENT_RECONCILIATION_VERSION:
        raise OpenBaoError("OpenBao reconciliation state is newer than this stack-setup version")
    if record is None:
        values = _state_values(identity)
        values["appliedVersion"] = 0
        record = SecretRecord(values, 0)
    return plan_access(client, record, readers)


def plan_removed_addon_access(
    client: OpenBaoClient, identity: ReconciliationIdentity, prefix: str
) -> AccessPlan:
    """Remove only a retired add-on's grants from cluster-bound owned readers."""
    record = client.read_secret(RECONCILIATION_STATE_PATH)
    if record is None:
        raise OpenBaoError("Reconciliation ownership state is missing")
    state = _load_state(record, identity, client=client)
    if state.applied_version > CURRENT_RECONCILIATION_VERSION:
        raise OpenBaoError("OpenBao reconciliation state is newer than this stack-setup version")
    readers = []
    for item in load_access(record.values.get("access")):
        retained = tuple(path for path in item.reader.records if not path.startswith(prefix))
        if retained:
            readers.append(replace(item.reader, records=retained))
    return plan_access(client, record, tuple(readers))


def _state_values(identity: ReconciliationIdentity) -> dict[str, JsonValue]:
    return {
        "schemaVersion": STATE_SCHEMA_VERSION,
        "appliedVersion": CURRENT_RECONCILIATION_VERSION,
        "client": identity.client,
        "clusterId": identity.cluster_id,
        "namespaceUid": identity.namespace_uid,
        "packageVersion": distribution_version("openbao-stack-setup"),
    }


def _required_state_text(values: dict[str, JsonValue], field: str) -> str:
    value = values[field]
    if not isinstance(value, str) or not value:
        raise OpenBaoError("OpenBao reconciliation state has invalid values")
    return value


def _require_bootstrap_passwords(
    client: OpenBaoClient, bootstrap_passwords: dict[str, str]
) -> None:
    known = {password.key for password in BOOTSTRAP_PASSWORDS}
    if not set(bootstrap_passwords).issubset(known) or any(
        not value for value in bootstrap_passwords.values()
    ):
        raise OpenBaoError("Bootstrap passwords are invalid")
    records: dict[str, SecretRecord | None] = {}
    for password in BOOTSTRAP_PASSWORDS:
        if password.key in bootstrap_passwords:
            continue
        record = records.setdefault(password.path, client.read_secret(password.path))
        if record is None:
            raise OpenBaoError("Existing OpenBao installation is missing a bootstrap password")
        value = record.values.get(password.field)
        if not isinstance(value, str) or not value:
            raise OpenBaoError("Existing OpenBao installation is missing a bootstrap password")


def _reconcile_replica(client: OpenBaoClient) -> int:
    source = client.read_secret(SMTP_REPLICA.source_path)
    if source is None:
        source = client.read_secret(SMTP_REPLICA.legacy_source_path)
        if source is None:
            raise OpenBaoError("Approved SMTP migration source record is missing")
        values = _smtp_values(source, allow_active_directory=True)
        client.write_secret(SMTP_REPLICA.source_path, values, 0)
        changed = 1
    else:
        values = _smtp_values(source)
        changed = 0

    for path in SMTP_REPLICA.destination_paths:
        destination = client.read_secret(path)
        if destination is None:
            client.write_secret(path, values, 0)
            changed += 1
            continue
        destination_values = _smtp_values(
            destination,
            allow_active_directory=path == SMTP_REPLICA.legacy_source_path,
        )
        if destination_values != values:
            raise OpenBaoError("Approved SMTP destination conflicts with its canonical record")
    return changed


def _smtp_values(
    source: SecretRecord, *, allow_active_directory: bool = False
) -> dict[str, JsonValue]:
    expected_fields = set(SMTP_REPLICA.fields)
    extra_fields = set(source.values) - expected_fields
    if extra_fields:
        if not allow_active_directory or extra_fields != set(ACTIVE_DIRECTORY_FIELDS):
            raise OpenBaoError("Approved SMTP record has an invalid field set")
        if any(
            not isinstance(source.values[field], str) or not source.values[field]
            for field in ACTIVE_DIRECTORY_FIELDS
        ):
            raise OpenBaoError("Approved Active Directory sibling record is incomplete")
    values: dict[str, JsonValue] = {}
    for field in SMTP_REPLICA.fields:
        value = source.values.get(field)
        if not isinstance(value, str):
            raise OpenBaoError("Approved SMTP record is incomplete")
        values[field] = value
    if bool(values[SMTP_REPLICA.fields[0]]) != bool(values[SMTP_REPLICA.fields[1]]):
        raise OpenBaoError("Approved SMTP record is incomplete")
    return values
