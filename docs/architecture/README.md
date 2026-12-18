# Architecture

## Packaging and ownership

The root [project definition](../../pyproject.toml) maps installed commands to modules in `src/k8s_stack_tooling/`. The [Dockerfile](../../Dockerfile) installs that package and its locked runtime dependencies, runs as a non-root user, and has no entrypoint. The calling Job, init container, or Deployment selects the command. Base and add-on charts own workload configuration, service accounts, and image pins.

Workstation commands live in [cli_tools/](../../cli_tools/). Host services such as [Proxmox Monitoring](../../services/proxmox_monitoring/) live in [services/](../../services/) alongside their systemd units. Both directories are excluded from the root source distribution and the operations image. See [release adoption](../releases.md).

## Operations image

| Source | Responsibility and inputs |
| --- | --- |
| [keycloak/](../../src/k8s_stack_tooling/keycloak/) | Reconcile realms, OIDC clients, roles, directory federation and users; send user-action emails. Browser and service clients share checked Keycloak reads and role mappings. [Identity rules](../../src/k8s_stack_tooling/keycloak/identity.py) also validate add-on approvals. |
| [opensearch/](../../src/k8s_stack_tooling/opensearch/) | `opensearch-provision user` waits for authenticated readiness before `upsert-opensearch-user`; `archive` registers the snapshot repository and index policy. `sync-ca` copies the public CA; `recover-ca` also restarts affected consumers. |
| [api/](../../src/k8s_stack_tooling/api/) | Shared HTTP and Kubernetes helpers, reconciliation locks and the public imports for Keycloak administration and Active Directory. |
| [maintenance/](../../src/k8s_stack_tooling/maintenance/) | Serve preloaded maintenance responses through Gunicorn. `MAINTENANCE_` settings select company name, optional logo path, and retry interval. |
| [agentgateway_trust.py](../../src/k8s_stack_tooling/agentgateway_trust.py) | Stage or promote [inspection-trust snapshots](../operations/agentgateway-trust.md) using in-cluster access and `AGENTGATEWAY_TRUST_` settings. |
| [gateway_catalog/](../../src/k8s_stack_tooling/gateway_catalog/) | Validate catalog, values and provider metadata; share refresh logic with OpenRouter Catalog Sync. |
| [request_capture/](../../src/k8s_stack_tooling/request_capture/) | Receive and seal records, supply collector code and authenticate archives. [Workstation commands](../../cli_tools/request_capture/) manage sessions and read archives. |
| [glitchtip/](../../src/k8s_stack_tooling/glitchtip/) and [opensearch_glitchtip/](../../src/k8s_stack_tooling/opensearch_glitchtip/) | Provision GlitchTip and preview or forward selected OpenSearch events. |
| [ldap_directory.py](../../src/k8s_stack_tooling/ldap_directory.py) | Read directory names in a temporary worker using mounted credentials and LDAPS trust. |
| [postgres/](../../src/k8s_stack_tooling/postgres/) | `postgres-backup` stages the backup script, collects encrypted archives and serves downloads for [stack-backup](../../cli_tools/stack_backup/README.md). `stage-documentdb-provisioner` stages scripts in `/runtime` for the separate DocumentDB client image. |
| [addons/](../../src/k8s_stack_tooling/addons/) | Parse manifests and client selection with one shared model; verify selected sources, compatibility, ownership, and image consumers. Acquisition is separate from offline validation. |

## Execution flows

**Application setup:** a chart supplies configuration and Secret references → a Tooling command reconciles the target service → the calling workload reports success or failure. For example, `upsert-oidc-client` reads `KC_INTERNAL_URL`, realm/client settings, and the desired confidential-client secret; it verifies that Keycloak persisted that secret. OpenBao preparation and Secret delivery are separate responsibilities described in the shared [architecture](https://github.com/neurwerk/docs_dev/blob/main/architecture/README.md) and [authentication](https://github.com/neurwerk/docs_dev/blob/main/architecture/authentication.md) guides.

**Maintenance:** the workstation `maintenance` CLI reads Base-approved route configuration and manages operator-owned maintenance resources. It verifies HTTPS responses for the maintenance marker before removing the backend. The image's `maintenance-server` only serves responses; it does not switch routes.

**Directory inspection:** the workstation `ldap-directory` CLI creates a temporary Pod and NetworkPolicy, runs `ldap-directory-worker`, displays directory names, then cleans up those temporary resources. The worker reads the mounted bind credential; the workstation does not retrieve its value. Read-only directory inspection still creates Kubernetes resources.

**Release inspection:** `platform-release` runs Base's release scripts in the explicitly selected Base checkout. Publication does not establish application readiness.

Add-ons own native payloads and thin product wrappers; [public helpers](../development/addon-helpers.md) own reusable Job handling and staging. Privileged setup verifies the complete selection before custody and never gives product code root authority. See [OpenBao operations](https://github.com/neurwerk/docs_dev/blob/main/operations/openbao.md#sources-and-artifacts) for source and artifact prerequisites.
