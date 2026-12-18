# Operations

## Select the execution environment

Run most workstation commands from their own `cli_tools/<project>/` directory with `uv run --frozen <command>`. Install the selected project's dependencies as described in [development](../development/README.md), and select the source revision through [release adoption](../releases.md).

Run `stack-setup preflight`, `bootstrap`, `reconcile`, `preserve-librechat`, and `purge-addon` from the **selected client checkout**. These commands verify the staged selection against pinned sources. Use the [setup invocation](../../cli_tools/openbao_stack_setup/README.md#select-the-target) to select the CLI project by absolute path while keeping the client working directory.

| Workstation command | Purpose and configuration owner |
| --- | --- |
| [stack-setup](../../cli_tools/openbao_stack_setup/README.md) | OpenBao setup, selected-definition reconciliation, recovery verification, and supported credential updates. Follow shared [OpenBao operations](https://github.com/neurwerk/docs_dev/blob/main/operations/openbao.md) for verified source selection and [recovery custody](https://github.com/neurwerk/docs_dev/blob/main/operations/recovery-custody.md) for protected packages. |
| [maintenance](../../cli_tools/maintenance/README.md) | Inspect or switch maintenance routes for an explicit Kubernetes context, using Base's approved configuration. |
| [monitoring-email](../../cli_tools/monitoring_email/) | Inspect, pause or restore Alertmanager and GlitchTip email for an explicit `--context`. Use `status` before changing settings; `disable` and `enable` support `--dry-run`. |
| [docling-tester](../../cli_tools/docling_tester/README.md) | Verify the local corpus or test a selected document conversion or gateway endpoint. |
| [stack-backup](../../cli_tools/stack_backup/README.md) | Run manual encrypted PostgreSQL backups, retry downloads and verify archive checksums offline. |
| `opensearch-logs` | Search indexed Kubernetes logs as JSON. [Source](../../cli_tools/opensearch_logs/src/opensearch_logs/main.py) defines filters and context selection; shared [Tools](https://github.com/neurwerk/docs_dev/blob/main/tools.md#find-a-workstation-command) provides invocation examples. It uses the Studio read-only credential and CA through a temporary loopback port-forward. |
| [ldap-directory](../../cli_tools/ldap_directory/README.md) | Inspect directory users/groups using live Active Directory configuration and a temporary in-cluster worker. Selects a published worker image from Tooling release metadata. |
| [keycloak-users](../../cli_tools/keycloak_users/README.md) | Manage local accounts in a selected realm using a non-secret local profile and browser authentication; does not use cluster bootstrap credentials. |
| [capture](../../cli_tools/request_capture/) | Run `diagnostics` for counters, `start` and `stop` for a bounded capture, or `replay` to build a synthetic fixture locally. Use `stop --output` to retrieve a sealed file. |
| [request-capture-read](../../cli_tools/request_capture/src/request_capture/read.py) | From `cli_tools/request_capture/`, decrypt a sealed file with authorized OpenBao access. Output is sensitive; use the login reader below for individual access. |
| [request-capture-login-read](../../cli_tools/keycloak_users/src/keycloak_users/capture_reader.py) | From `cli_tools/keycloak_users/`, read a sealed session with your individual Keycloak login. Follow the [diagnostic request capture exception](https://github.com/neurwerk/docs_dev/blob/main/conventions/security.md#diagnostic-request-capture) and [session cleanup procedure](https://github.com/neurwerk/docs_dev/blob/main/operations/request-capture.md#close-and-verify). |
| [platform-release](../../cli_tools/platform_release/README.md) | Inspect, prepare, check, and publish Base releases using an explicit trusted Base repository and its release scripts. |
| [release-manager](release-manager.md) | Target-first workstation menus for Base, Tooling and setup, using the existing `cli_tools/platform_release/` environment. |
| [openrouter-catalog-sync](../../cli_tools/openrouter_catalog_sync/README.md) | Generate or check client model values and pricing from an explicit selection policy and OpenRouter's public model API. |
| [inference-runtime-manager](../../cli_tools/inference_runtime_manager/README.md) | Download model artifacts and manage inference containers through explicitly selected Docker contexts, with saved workstation configuration. |

Run `uv run --frozen gateway-model-metadata refresh --help` from the Tooling root for provider metadata refresh. It previews local values by default; writing requires `--write` and `--output`. The [connection test](../../cli_tools/connection_test/connection_test.sh) runs on the target server. [Proxmox Monitoring](../../services/proxmox_monitoring/) runs on the host under systemd.

## Container commands

Use the owning chart's workload definition for the image command, environment, mounts, and service account. The complete command mapping is in [pyproject.toml](../../pyproject.toml); component responsibilities are in [architecture](../architecture/README.md). The image has no default command and does not include `stack-setup` or the other standalone CLI projects.

`agentgateway-trust-publish` stages or promotes [inspection trust](agentgateway-trust.md). `request-capture-receive` seals a session. The standalone `request-capture-connect` and the session collector use the same CONNECT decoder. Keep both the standalone decoder and metadata refresh available through the Copilot integration.

For configuration failures, compare the workload's supplied keys with the selected command's parser. For example, `maintenance-server` reads `MAINTENANCE_COMPANY_NAME`, `MAINTENANCE_LOGO_PATH`, and `MAINTENANCE_RETRY_AFTER`; its logo path must be an absolute PNG or SVG path. Do not substitute workstation configuration files for workload settings.

### Troubleshoot Keycloak and OpenSearch provisioning

Start with the failed operation, HTTP status and error code. If an identifier is necessary, follow [provisioning diagnostics](https://github.com/neurwerk/docs_dev/blob/main/conventions/security.md#provisioning-diagnostics). An authorized administrator must first verify that a non-administrator cannot read the affected Job's Pod logs, search indexes, or exports. Studio requires `opensearch-admin` for its viewer; that check does not cover other access paths. If any destination is unverified, keep the defaults.

For that Job only, set `PROVISIONING_LOG_LEVEL=DEBUG` and `PROVISIONING_ADMIN_ONLY_LOGS_VERIFIED_AT` to the Unix time in seconds when you verified access. The timestamp records your check; Tooling cannot check log permissions itself. For 15 minutes after verification, failures can also identify the affected account, group, client or role. Remove both settings after troubleshooting and keep retained logs restricted.

## Verification

For approved machine identities, see [scoped service clients](scoped-service-clients.md); the legacy OIDC upsert command does not reconcile exact service-account grants.

Use the tool's operation-specific result: maintenance checks routing through HTTPS and directory inspection returns names. `stack-setup status` reports initialization, custody checkpoint, and selections; it does not prove policy, token, or workload health. Follow the shared [post-deployment checks](https://github.com/neurwerk/docs_dev/blob/main/operations/upgrades.md#after-deployment) for application readiness after an approved deployment.

Release publication and deployment selection remain separate. Follow shared [image releases](https://github.com/neurwerk/docs_dev/blob/main/operations/image-releases.md) for registry verification and image-pin changes, and [platform upgrades](https://github.com/neurwerk/docs_dev/blob/main/operations/upgrades.md) for client adoption.

The operator runs OpenBao reconciliation and release commands from their workstation at the reviewed revision. Before using frozen execution, require the exact published shared package artifact and a genuine committed lock. A local candidate checkout or passing offline check does not supply those artifacts. [Add-on helpers](../development/addon-helpers.md) and shared [add-on conventions](https://github.com/neurwerk/docs_dev/blob/main/conventions/addons.md) describe scoped product execution, not privileged setup entry points.
