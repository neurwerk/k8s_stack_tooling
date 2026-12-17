"""Idempotently create an OpenSearch ingest user.

Run as a Helm post-install/post-upgrade Job inside the cluster.
Creates/updates an internal user carrying the ingest role as a backend role,
using ``INGEST_PASSWORD`` from a local Secret managed by External Secrets Operator
and backed by OpenBao.

The role itself (permissions) is owned by the Helm chart's security bootstrap
(securityadmin.sh); this tool never touches role definitions.

Fully parameterized via environment variables -- no app-specific hardcoding.
"""

from __future__ import annotations

import os

from k8s_stack_tooling.api.http import fail_request, log, provisioning_command, request
from k8s_stack_tooling.api.kubernetes import run_with_reconciliation_lock


def _upsert_user(
    base_url: str,
    auth: tuple[str, str],
    username: str,
    password: str,
    backend_roles: list[str],
) -> None:
    """Create or update an OpenSearch internal user with backend roles."""
    url = f"{base_url}/_plugins/_security/api/internalusers/{username}"
    body = {
        "password": password,
        "backend_roles": backend_roles,
        "attributes": {},
    }
    status, data = request(url, method="PUT", auth=auth, body=body)
    if status not in (200, 201):
        fail_request("OpenSearch internal user upsert", status, data, account=username)
    log(f"OpenSearch internal user upserted (HTTP {status}).")


# ── Main ──────────────────────────────────────────────────────────────────


def _reconcile() -> None:
    base_url: str = os.environ["OPENSEARCH_INTERNAL_URL"].rstrip("/")
    admin_user: str = os.environ["OPENSEARCH_ADMIN_USER"]
    admin_pass: str = os.environ["OPENSEARCH_ADMIN_PASSWORD"]
    ingest_user: str = os.environ["INGEST_USER"]
    ingest_role: str = os.environ.get("INGEST_ROLE", "fluent_bit_ingest_role")
    ingest_password: str = os.environ.get("INGEST_PASSWORD", "")
    if not ingest_password:
        log("ERROR: INGEST_PASSWORD must not be empty.")
        raise SystemExit(1)

    auth = (admin_user, admin_pass)

    log("=== OpenSearch ingest user setup started ===")

    _upsert_user(
        base_url,
        auth,
        ingest_user,
        ingest_password,
        [ingest_role],
    )

    log("=== OpenSearch ingest user setup complete ===")


@provisioning_command
def main() -> None:
    """Reconcile an OpenSearch user while holding the optional shared Lease."""
    run_with_reconciliation_lock(_reconcile)


if __name__ == "__main__":
    main()
