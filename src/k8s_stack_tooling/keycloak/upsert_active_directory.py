"""Reconcile the managed Microsoft Active Directory provider in Keycloak.

The Helm Job contract uses the common ``KC_INTERNAL_URL``, ``KC_HEALTH_PORT``,
``KC_ADMIN_USER``, ``KC_ADMIN_PASSWORD``, and ``KC_REALM`` variables. Its
provider-specific contract is:

- ``KC_ACTIVE_DIRECTORY_ENABLED``: ``true`` or ``false``; defaults to ``false``.
- ``KC_ACTIVE_DIRECTORY_CONNECTION_URL``: ``ldaps://host:636``, or ``ldap://host:389``
  only with ``KC_ACTIVE_DIRECTORY_ALLOW_INSECURE_LDAP=true`` (default: false).
- ``KC_ACTIVE_DIRECTORY_USERS_DN`` and ``KC_ACTIVE_DIRECTORY_GROUPS_DN``.
- ``KC_ACTIVE_DIRECTORY_USERNAME_ATTRIBUTE``: ``sAMAccountName`` or
  ``userPrincipalName``.
- Exactly one nonempty JSON array: ``KC_ACTIVE_DIRECTORY_GROUP_NAMES`` (legacy)
  or ``KC_ACTIVE_DIRECTORY_GROUP_MAPPINGS`` with ``sourceName`` / ``targetParent`` objects.
- ``KC_ACTIVE_DIRECTORY_DIRECTORY_GROUPS_ENABLED``: import other groups without roles;
  ``KC_ACTIVE_DIRECTORY_DIRECTORY_GROUPS_EXCLUDE_PREFIXES``: JSON literal-prefix exclusions.
- ``KC_ACTIVE_DIRECTORY_BIND_DN``: an AD bind DN or UPN principal, plus
  ``KC_ACTIVE_DIRECTORY_BIND_CREDENTIAL``.
- ``KC_ACTIVE_DIRECTORY_EMAIL_VERIFIED``: required to be ``true``.
- ``KC_ACTIVE_DIRECTORY_CONNECTION_TIMEOUT_MS`` / ``KC_ACTIVE_DIRECTORY_READ_TIMEOUT_MS``:
  1-10000 milliseconds; defaults 5000 / 10000, within the 30-second Admin API deadline.

Only ``KC_ACTIVE_DIRECTORY_ENABLED`` is read in disabled mode, so no bind
credential needs to be materialized when federation is disabled.
"""

import json
import logging
import os
from collections.abc import Mapping
from typing import NoReturn

import requests

from k8s_stack_tooling.api.http import provisioning_command, wait_for_service
from k8s_stack_tooling.api.keycloak import get_admin_token
from k8s_stack_tooling.api.keycloak_active_directory import (
    ActiveDirectoryConfig,
    ActiveDirectoryError,
    GroupMapping,
    reconcile_active_directory,
)

logging.basicConfig(level=logging.INFO)
logger = logging.getLogger(__name__)

ENV_PREFIX = "KC_ACTIVE_DIRECTORY_"


def _die(message: str) -> NoReturn:
    logger.error(message)
    raise SystemExit(1)


def _required(environment: Mapping[str, str], name: str) -> str:
    value = environment.get(name, "").strip()
    if not value:
        _die(f"{name} is required when KC_ACTIVE_DIRECTORY_ENABLED is true")
    return value


def _required_secret(environment: Mapping[str, str], name: str) -> str:
    value = environment.get(name, "")
    if not value.strip():
        _die(f"{name} is required when KC_ACTIVE_DIRECTORY_ENABLED is true")
    return value


def _parse_bool(value: str, name: str) -> bool:
    normalized = value.strip().lower()
    if normalized == "true":
        return True
    if normalized == "false":
        return False
    _die(f"{name} must be true or false")


def _strings(
    environment: Mapping[str, str], key: str, *, required: bool = False
) -> tuple[str, ...]:
    name = ENV_PREFIX + key
    raw = _required(environment, name) if required else environment.get(name, "[]")
    error = f"{name} must be a JSON array of strings"
    try:
        values = json.loads(raw)
    except json.JSONDecodeError:
        _die(error)
    if not isinstance(values, list) or not all(isinstance(value, str) for value in values):
        _die(error)
    return tuple(values)


def _group_mappings(environment: Mapping[str, str]) -> tuple[GroupMapping, ...]:
    error = f"{ENV_PREFIX}GROUP_MAPPINGS must be a JSON array of sourceName/targetParent objects"
    try:
        mappings = json.loads(environment.get(f"{ENV_PREFIX}GROUP_MAPPINGS", "[]"))
    except json.JSONDecodeError:
        _die(error)
    if not isinstance(mappings, list) or not all(
        isinstance(mapping, dict)
        and not mapping.keys() - {"sourceName", "targetParent", "includeNestedMembers"}
        and isinstance(mapping.get("sourceName"), str)
        and isinstance(mapping.get("targetParent"), str)
        for mapping in mappings
    ):
        _die(error)
    return tuple(
        GroupMapping(
            mapping["sourceName"],
            mapping["targetParent"],
            mapping.get("includeNestedMembers", False),
        )
        for mapping in mappings
    )


def config_from_environment(
    environment: Mapping[str, str],
) -> ActiveDirectoryConfig | None:
    enabled = _parse_bool(
        environment.get(f"{ENV_PREFIX}ENABLED", "false"),
        f"{ENV_PREFIX}ENABLED",
    )
    if not enabled:
        return None

    email_verified = _parse_bool(
        _required(environment, f"{ENV_PREFIX}EMAIL_VERIFIED"),
        f"{ENV_PREFIX}EMAIL_VERIFIED",
    )
    try:
        connect_timeout = int(environment.get(f"{ENV_PREFIX}CONNECTION_TIMEOUT_MS", "5000"))
        read_timeout = int(environment.get(f"{ENV_PREFIX}READ_TIMEOUT_MS", "10000"))
    except ValueError:
        _die("Active Directory connection and read timeouts must be integers")

    try:
        return ActiveDirectoryConfig(
            connection_url=environment.get(f"{ENV_PREFIX}CONNECTION_URL", ""),
            users_dn=_required(environment, f"{ENV_PREFIX}USERS_DN"),
            groups_dn=_required(environment, f"{ENV_PREFIX}GROUPS_DN"),
            username_attribute=_required(environment, f"{ENV_PREFIX}USERNAME_ATTRIBUTE"),
            group_names=_strings(environment, "GROUP_NAMES"),
            group_mappings=_group_mappings(environment),
            addon_group_targets=_strings(environment, "ADDON_GROUP_TARGETS", required=True),
            allow_insecure_ldap=_parse_bool(
                environment.get(f"{ENV_PREFIX}ALLOW_INSECURE_LDAP", "false"),
                f"{ENV_PREFIX}ALLOW_INSECURE_LDAP",
            ),
            bind_dn=_required(environment, f"{ENV_PREFIX}BIND_DN"),
            bind_credential=_required_secret(environment, f"{ENV_PREFIX}BIND_CREDENTIAL"),
            email_verified=email_verified,
            connection_timeout_ms=connect_timeout,
            read_timeout_ms=read_timeout,
            import_directory_groups=_parse_bool(
                environment.get(f"{ENV_PREFIX}DIRECTORY_GROUPS_ENABLED", "false"),
                f"{ENV_PREFIX}DIRECTORY_GROUPS_ENABLED",
            ),
            directory_group_exclude_prefixes=_strings(
                environment, "DIRECTORY_GROUPS_EXCLUDE_PREFIXES"
            ),
        )
    except ValueError as exc:
        _die(str(exc))


@provisioning_command
def main() -> None:
    keycloak_url = os.environ["KC_INTERNAL_URL"]
    health_port = os.environ.get("KC_HEALTH_PORT", "9000")
    realm_name = os.environ["KC_REALM"]
    try:
        config = config_from_environment(os.environ)
        wait_for_service(
            f"{keycloak_url}:{health_port}/health/ready",
            prefix="keycloak-active-directory",
        )
        token = get_admin_token(
            keycloak_url,
            os.environ["KC_ADMIN_USER"],
            os.environ["KC_ADMIN_PASSWORD"],
        )
        with requests.Session() as session:
            session.headers.update({"Authorization": f"Bearer {token}"})
            reconcile_active_directory(keycloak_url, realm_name, session, config)
    except requests.RequestException:
        _die("Active Directory reconciliation failed: Keycloak transport error")
    except ActiveDirectoryError as exc:
        logger.error("Active Directory reconciliation failed: %s", exc)
        raise SystemExit(1) from None

    state = "enabled" if config is not None else "disabled"
    logger.info("Active Directory federation is reconciled and %s", state)


if __name__ == "__main__":
    main()
