"""Declare the reviewed OpenBao and Kubernetes reconciliation catalog."""

from __future__ import annotations

import re
from dataclasses import dataclass

RECONCILIATION_STATE_PATH = "stack-setup/reconciliation-state"
CONTEXTFORGE_PROVIDER_APPS_PATH = "contextforge/provider-apps"
REJECTION_DEBUG_PATH = "monitor-agentgateway-extproc/langfuse-debug"
REJECTION_DEBUG_ROLE = "monitor-agentgateway-extproc-rejection-debug"
ACTIVE_DIRECTORY_FIELDS = ("activeDirectoryBindDn", "activeDirectoryBindCredential")
TAILSCALE_OAUTH_PATH = "tailscale/external"
TAILSCALE_OAUTH_FIELDS = ("client_id", "client_secret")
MONITORING_NAMESPACE = "monitor-kube-prometheus-stack"
MONITORING_KEYS = {
    "username": "username",
    "password": "password",
    "server.crt": "serverCertificate",
}


def monitoring_record(server: str) -> str:
    """Constrain both policy construction and workstation lookups to one approved ID."""
    if not re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{0,43}[a-z0-9])?", server):
        raise ValueError("Invalid monitoring server ID")
    return f"{MONITORING_NAMESPACE}/physical-hosts/{server}"


ROLE_NAMESPACES: tuple[str, ...] = (
    "auth-keycloak",
    "auth-keycloak-api-key-bridge",
    "frontend-studio",
    "infra-agentgateway",
    "infra-cert-manager",
    "infra-postgres-auth",
    "infra-postgres-operations",
    "monitor-fluent-bit",
    "monitor-kube-prometheus-stack",
    "monitor-langfuse",
    "monitor-opensearch",
    "monitor-pii-engine",
)


@dataclass(frozen=True)
class SecretReplica:
    """Allow exact fields to be copied between namespace-isolated records."""

    source_path: str
    legacy_source_path: str
    destination_paths: tuple[str, ...]
    fields: tuple[str, ...]


SMTP_REPLICA = SecretReplica(
    "stack-setup/providers/smtp",
    "auth-keycloak/external",
    (
        "auth-keycloak/external",
        "monitor-kube-prometheus-stack/external",
        "monitor-opensearch/external",
    ),
    ("smtpUsername", "smtpPassword"),
)


@dataclass(frozen=True)
class ExternalSecretTarget:
    """Identify one ExternalSecret and its namespace-local target Secret."""

    name: str
    namespace: str
    target_secret: str


@dataclass(frozen=True)
class SecretStoreTarget:
    """Identify one namespace-local OpenBao SecretStore."""

    name: str
    namespace: str


@dataclass(frozen=True)
class HelmReleaseTarget:
    """Identify one HelmRelease and its allowed convergence time."""

    name: str
    namespace: str
    timeout_seconds: int = 900


@dataclass(frozen=True)
class ProviderRefreshTarget:
    """Bind an OpenBao provider record to its runtime resources."""

    path: str
    fields: tuple[str, ...]
    external_secret: ExternalSecretTarget
    helm_releases: tuple[HelmReleaseTarget, ...] = ()


WHISPER_RUNTIME_PATH = "infra-agentgateway/whisper-runtime"
DOCLING_RUNTIME_PATH = "infra-agentgateway/docling-runtime"
DOCLING_CALLER_PATH = "monitor-agentgateway-extproc/docling-gateway"
DOCLING_VERIFIER_PATH = "auth-keycloak-api-key-bridge/extproc-docling-verifier"
DOCLING_OIDC_PATH = "auth-keycloak/extproc-docling"


@dataclass(frozen=True)
class NativeGatewayDelivery:
    """One exact ExternalSecret mapping required before staging a native key."""

    namespace: str
    name: str
    path: str
    property: str
    key: str


WHISPER_RUNTIME_DELIVERY = NativeGatewayDelivery(
    "infra-agentgateway", "agentgateway-whisper-runtime", WHISPER_RUNTIME_PATH, "apiKey", "api-key"
)
NATIVE_RUNTIME_DELIVERIES = {
    "whisper": WHISPER_RUNTIME_DELIVERY,
    "tts-german": NativeGatewayDelivery(
        "infra-agentgateway",
        "agentgateway-tts-german-runtime",
        "infra-agentgateway/tts-german-runtime",
        "apiKey",
        "api-key",
    ),
    "ner-multilingual": NativeGatewayDelivery(
        "infra-agentgateway",
        "agentgateway-ner-multilingual-runtime",
        "infra-agentgateway/ner-multilingual-runtime",
        "apiKey",
        "api-key",
    ),
    "diarization-general-gateway": NativeGatewayDelivery(
        "infra-agentgateway",
        "agentgateway-diarization-general-gateway-runtime",
        "infra-agentgateway/diarization-general-gateway-runtime",
        "apiKey",
        "api-key",
    ),
}
DOCLING_DIRECT_DELIVERY = NativeGatewayDelivery(
    "monitor-agentgateway-extproc",
    "monitor-agentgateway-extproc-docling-secret",
    "monitor-agentgateway-extproc/internal",
    "doclingApiKey",
    "api-key",
)
DOCLING_GATEWAY_DELIVERIES = (
    NativeGatewayDelivery(
        "infra-agentgateway",
        "agentgateway-docling-runtime",
        DOCLING_RUNTIME_PATH,
        "apiKey",
        "api-key",
    ),
    NativeGatewayDelivery(
        "monitor-agentgateway-extproc",
        "extproc-docling-gateway-key",
        DOCLING_CALLER_PATH,
        "callerKey",
        "api-key",
    ),
    NativeGatewayDelivery(
        "auth-keycloak-api-key-bridge",
        "extproc-docling-gateway-verifier",
        DOCLING_VERIFIER_PATH,
        "sha256",
        "sha256",
    ),
    NativeGatewayDelivery(
        "auth-keycloak",
        "extproc-docling-oidc-secret",
        DOCLING_OIDC_PATH,
        "clientSecret",
        "clientSecret",
    ),
)


AUTH_KEYCLOAK_SMTP_EXTERNAL_SECRET = ExternalSecretTarget(
    "auth-keycloak-smtp-secret", "auth-keycloak", "auth-keycloak-smtp-secret"
)
AUTH_KEYCLOAK_ACTIVE_DIRECTORY_EXTERNAL_SECRET = ExternalSecretTarget(
    "auth-keycloak-active-directory-secret",
    "auth-keycloak",
    "auth-keycloak-active-directory-secret",
)
AUTH_KEYCLOAK_ACTIVE_DIRECTORY_HELM_RELEASE = HelmReleaseTarget(
    "keycloak-active-directory", "auth-keycloak"
)
MONITOR_KUBE_PROMETHEUS_STACK_SMTP_EXTERNAL_SECRET = ExternalSecretTarget(
    "monitor-kube-prometheus-stack-smtp-secret",
    "monitor-kube-prometheus-stack",
    "monitor-kube-prometheus-stack-smtp-secret",
)
MONITOR_OPENSEARCH_EXTERNAL_SECRET = ExternalSecretTarget(
    "monitor-opensearch-secret", "monitor-opensearch", "monitor-opensearch-secret"
)
INFRA_AGENTGATEWAY_EXTERNAL_SECRET = ExternalSecretTarget(
    "infra-agentgateway-secrets", "infra-agentgateway", "infra-agentgateway-secrets"
)
CERT_MANAGER_ISSUERS_EXTERNAL_SECRET = ExternalSecretTarget(
    "cert-manager-issuers-values", "infra-cert-manager", "cert-manager-issuers-values"
)
CONTEXTFORGE_SECRET_STORE = SecretStoreTarget("contextforge-openbao-secret-store", "contextforge")
CONTEXTFORGE_EXTERNAL_SECRETS = (
    ExternalSecretTarget("contextforge-runtime", "contextforge", "contextforge-runtime"),
    ExternalSecretTarget(
        "contextforge-postgres-values", "infra-postgres-operations", "contextforge-postgres-values"
    ),
)
DOCLING_NAMESPACES = ("docling", "monitor-agentgateway-extproc")
MONITOR_AGENTGATEWAY_EXTPROC_IMAGE_INSPECTION_EXTERNAL_SECRET = ExternalSecretTarget(
    "monitor-agentgateway-extproc-image-inspection-secret",
    "monitor-agentgateway-extproc",
    "monitor-agentgateway-extproc-image-inspection-secret",
)
TAILSCALE_SECRET_STORE = SecretStoreTarget("tailscale-openbao-secret-store", "tailscale")
TAILSCALE_EXTERNAL_SECRET = ExternalSecretTarget("operator-oauth", "tailscale", "operator-oauth")
GLITCHTIP_SECRET_STORE = SecretStoreTarget("glitchtip-openbao-secret-store", "glitchtip")
GLITCHTIP_POSTGRES_EXTERNAL_SECRET = ExternalSecretTarget(
    "glitchtip-postgres-values", "infra-postgres-operations", "glitchtip-postgres-values"
)
REJECTION_DEBUG_EXTERNAL_SECRETS = (
    ExternalSecretTarget(
        "monitor-langfuse-rejection-debug", "monitor-langfuse", "monitor-langfuse-rejection-debug"
    ),
)

BOOTSTRAP_EXTERNAL_SECRETS: tuple[ExternalSecretTarget, ...] = (
    ExternalSecretTarget(
        "auth-keycloak-openbao-secret", "auth-keycloak", "auth-keycloak-openbao-secret"
    ),
    ExternalSecretTarget("auth-keycloak-secrets", "auth-keycloak", "auth-keycloak-secrets"),
    AUTH_KEYCLOAK_SMTP_EXTERNAL_SECRET,
    ExternalSecretTarget(
        "auth-keycloak-api-key-bridge-openbao-secret",
        "auth-keycloak-api-key-bridge",
        "auth-keycloak-api-key-bridge-openbao-secret",
    ),
    ExternalSecretTarget(
        "frontend-studio-openbao-secret", "frontend-studio", "frontend-studio-openbao-secret"
    ),
    INFRA_AGENTGATEWAY_EXTERNAL_SECRET,
    CERT_MANAGER_ISSUERS_EXTERNAL_SECRET,
    ExternalSecretTarget("postgres-auth-values", "infra-postgres-auth", "postgres-auth-values"),
    ExternalSecretTarget(
        "postgres-operations-values", "infra-postgres-operations", "postgres-operations-values"
    ),
    ExternalSecretTarget(
        "monitor-fluent-bit-shared-ingest-secret",
        "monitor-fluent-bit",
        "monitor-fluent-bit-shared-ingest-secret",
    ),
    ExternalSecretTarget(
        "monitor-kube-prometheus-stack-secret",
        "monitor-kube-prometheus-stack",
        "monitor-kube-prometheus-stack-secret",
    ),
    MONITOR_KUBE_PROMETHEUS_STACK_SMTP_EXTERNAL_SECRET,
    ExternalSecretTarget(
        "monitor-langfuse-secrets", "monitor-langfuse", "monitor-langfuse-secrets"
    ),
    MONITOR_OPENSEARCH_EXTERNAL_SECRET,
    ExternalSecretTarget(
        "monitor-pii-engine-secrets", "monitor-pii-engine", "monitor-pii-engine-secrets"
    ),
)

BOOTSTRAP_SECRET_STORES: tuple[SecretStoreTarget, ...] = (
    SecretStoreTarget("auth-keycloak-openbao-secret-store", "auth-keycloak"),
    SecretStoreTarget(
        "auth-keycloak-api-key-bridge-openbao-secret-store", "auth-keycloak-api-key-bridge"
    ),
    SecretStoreTarget("frontend-studio-openbao-secret-store", "frontend-studio"),
    SecretStoreTarget("infra-agentgateway-openbao-secret-store", "infra-agentgateway"),
    SecretStoreTarget("infra-cert-manager-openbao-secret-store", "infra-cert-manager"),
    SecretStoreTarget("infra-postgres-auth-openbao-secret-store", "infra-postgres-auth"),
    SecretStoreTarget(
        "infra-postgres-operations-openbao-secret-store", "infra-postgres-operations"
    ),
    SecretStoreTarget("monitor-fluent-bit-openbao-secret-store", "monitor-fluent-bit"),
    SecretStoreTarget(
        "monitor-kube-prometheus-stack-openbao-secret-store", "monitor-kube-prometheus-stack"
    ),
    SecretStoreTarget("monitor-langfuse-openbao-secret-store", "monitor-langfuse"),
    SecretStoreTarget("monitor-opensearch-openbao-secret-store", "monitor-opensearch"),
    SecretStoreTarget("monitor-pii-engine-openbao-secret-store", "monitor-pii-engine"),
)

BOOTSTRAP_HELM_RELEASES: tuple[HelmReleaseTarget, ...] = (
    HelmReleaseTarget("cert-manager-issuers", "infra-cert-manager", 1800),
    HelmReleaseTarget("postgres-auth", "infra-postgres-auth", 1800),
    HelmReleaseTarget("postgres-operations", "infra-postgres-operations", 1800),
    HelmReleaseTarget("kube-prometheus-stack", "monitor-kube-prometheus-stack", 1800),
    HelmReleaseTarget("opensearch", "monitor-opensearch", 1800),
    HelmReleaseTarget("pii-engine", "monitor-pii-engine", 1800),
)

PROVIDER_REFRESH_TARGETS: tuple[ProviderRefreshTarget, ...] = (
    *(
        ProviderRefreshTarget(
            delivery.path,
            (delivery.property,),
            ExternalSecretTarget(delivery.name, delivery.namespace, delivery.name),
        )
        for delivery in NATIVE_RUNTIME_DELIVERIES.values()
    ),
    ProviderRefreshTarget(TAILSCALE_OAUTH_PATH, TAILSCALE_OAUTH_FIELDS, TAILSCALE_EXTERNAL_SECRET),
    ProviderRefreshTarget(
        "glitchtip/external",
        ("smtpUsername", "smtpPassword"),
        ExternalSecretTarget("glitchtip-runtime", "glitchtip", "glitchtip-runtime"),
    ),
    ProviderRefreshTarget(
        "glitchtip/owner",
        ("email", "password"),
        ExternalSecretTarget("glitchtip-owner", "glitchtip", "glitchtip-owner"),
    ),
    ProviderRefreshTarget(
        "monitor-agentgateway-extproc/external",
        ("apiKey",),
        MONITOR_AGENTGATEWAY_EXTPROC_IMAGE_INSPECTION_EXTERNAL_SECRET,
    ),
    ProviderRefreshTarget(
        "infra-agentgateway/external",
        ("openrouterApiKey", "deepseekApiKey", "braveApiKey", "ovhApiKey"),
        INFRA_AGENTGATEWAY_EXTERNAL_SECRET,
        (HelmReleaseTarget("agentgateway", "infra-agentgateway"),),
    ),
    ProviderRefreshTarget(
        "infra-cert-manager/external",
        ("accessKeyId", "secretAccessKey"),
        CERT_MANAGER_ISSUERS_EXTERNAL_SECRET,
        (HelmReleaseTarget("cert-manager-issuers", "infra-cert-manager"),),
    ),
    ProviderRefreshTarget(
        "auth-keycloak/external",
        ("smtpUsername", "smtpPassword"),
        AUTH_KEYCLOAK_SMTP_EXTERNAL_SECRET,
        (HelmReleaseTarget("keycloak", "auth-keycloak"),),
    ),
    ProviderRefreshTarget(
        "monitor-kube-prometheus-stack/external",
        ("smtpUsername", "smtpPassword"),
        MONITOR_KUBE_PROMETHEUS_STACK_SMTP_EXTERNAL_SECRET,
        (HelmReleaseTarget("kube-prometheus-stack", "monitor-kube-prometheus-stack"),),
    ),
    ProviderRefreshTarget(
        "monitor-opensearch/external",
        ("smtpUsername", "smtpPassword"),
        MONITOR_OPENSEARCH_EXTERNAL_SECRET,
    ),
    ProviderRefreshTarget(
        "auth-keycloak/external",
        ACTIVE_DIRECTORY_FIELDS,
        AUTH_KEYCLOAK_ACTIVE_DIRECTORY_EXTERNAL_SECRET,
        (AUTH_KEYCLOAK_ACTIVE_DIRECTORY_HELM_RELEASE,),
    ),
)


def namespace_policy(namespace: str) -> str:
    """Return the exact namespace-scoped External Secrets read policy."""
    if namespace == "tailscale":
        return f"""path "secret/data/{TAILSCALE_OAUTH_PATH}" {{
  capabilities = ["read"]
}}

path "secret/metadata/{TAILSCALE_OAUTH_PATH}" {{
  capabilities = ["read"]
}}
"""
    if namespace == "contextforge":
        # Native OAuth records must never be readable through the ESO role.
        return """path "secret/data/contextforge/internal" {
  capabilities = ["read"]
}

path "secret/metadata/contextforge/internal" {
  capabilities = ["read"]
}

path "secret/data/contextforge/provider-apps" {
  capabilities = ["read"]
}

path "secret/metadata/contextforge/provider-apps" {
  capabilities = ["read"]
}
"""
    if namespace not in (
        *ROLE_NAMESPACES,
        "glitchtip",
        *DOCLING_NAMESPACES,
    ):
        raise ValueError("Namespace is not present in the reconciliation catalog")
    policy = f"""path "secret/data/{namespace}/*" {{
  capabilities = ["read"]
}}

path "secret/metadata/{namespace}" {{
  capabilities = ["read", "list"]
}}

path "secret/metadata/{namespace}/*" {{
  capabilities = ["read", "list"]
}}
"""
    if namespace == "monitor-agentgateway-extproc":
        # The Docling namespace role must never inherit access to debug content credentials.
        policy += (
            f'\npath "secret/data/{REJECTION_DEBUG_PATH}" {{ capabilities = ["deny"] }}\n'
            f'path "secret/metadata/{REJECTION_DEBUG_PATH}" {{ capabilities = ["deny"] }}\n'
        )
    return policy


def secret_operator_policy(
    managed_paths: tuple[str, ...], *, monitoring_hosts: tuple[str, ...] = ()
) -> str:
    """Restrict routine provider updates to catalog-approved exact records."""
    blocks = []
    exporters = {monitoring_record(server) for server in monitoring_hosts}
    creatable_paths = {
        *exporters,
        "monitor-agentgateway-extproc/external",
        CONTEXTFORGE_PROVIDER_APPS_PATH,
        TAILSCALE_OAUTH_PATH,
        *(delivery.path for delivery in NATIVE_RUNTIME_DELIVERIES.values()),
    }
    for path in sorted(set(managed_paths) | exporters):
        capabilities = (
            '["create", "read", "update"]' if path in creatable_paths else '["read", "update"]'
        )
        blocks.append(
            f"""path "secret/data/{path}" {{
  capabilities = {capabilities}
}}

path "secret/metadata/{path}" {{
  capabilities = ["read"]
}}"""
        )
    return "\n\n".join(blocks) + "\n"


def contextforge_oauth_policy() -> str:
    """Limit the native v1.0.11 backend to OAuth KV v2 data and hard deletion."""
    return """path "secret/data/contextforge/oauth/*" {
  capabilities = ["create", "read", "update", "delete"]
}

path "secret/metadata/contextforge/oauth/*" {
  capabilities = ["delete"]
}
"""
