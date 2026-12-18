"""Idempotently create/update the Keycloak realm used by all apps.

Run as a Helm post-install/post-upgrade Job inside the cluster.
Imports shared helpers from :mod:`k8s_stack_tooling.api`.
"""

from __future__ import annotations

import os

from k8s_stack_tooling.api.http import log, provisioning_command, wait_for_service
from k8s_stack_tooling.api.keycloak import get_admin_token, upsert_realm_api


@provisioning_command
def main() -> None:
    base_url: str = os.environ["KC_INTERNAL_URL"]
    health_port: str = os.environ.get("KC_HEALTH_PORT", "9000")
    health_url = f"{base_url}:{health_port}/health/ready"
    admin_user: str = os.environ["KC_ADMIN_USER"]
    admin_pass: str = os.environ["KC_ADMIN_PASSWORD"]
    realm: str = os.environ["KC_REALM"]

    log("=== Realm init started ===")

    wait_for_service(health_url, prefix="keycloak-realm-init")
    token = get_admin_token(base_url, admin_user, admin_pass)
    upsert_realm_api(base_url, token, realm)

    log("=== Realm init complete ===")


if __name__ == "__main__":
    main()
