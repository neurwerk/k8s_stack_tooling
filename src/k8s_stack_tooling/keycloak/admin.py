"""Keycloak admin operations for provisioning commands.

Provides token acquisition, client CRUD, realm CRUD, audience mapper, and
service account role assignment.  All HTTP calls go through
:mod:`k8s_stack_tooling.api.http`.
"""

from __future__ import annotations

import os
import re
import time
from collections.abc import Mapping
from dataclasses import dataclass
from typing import TypedDict, cast
from urllib.parse import quote, urlencode

from k8s_stack_tooling.api.http import debug_identifiers, fail_request, log, request
from k8s_stack_tooling.keycloak.identity import Resource


def _resources(url: str, headers: dict[str, str], operation: str) -> list[dict[str, object]]:
    """Only a successful JSON list can establish absence."""
    status, data = request(url, method="GET", headers=headers)
    if status != 200 or not isinstance(data, list) or not all(isinstance(r, dict) for r in data):
        fail_request(operation, status, data)
    return data


def _resource_id(resource: object, operation: str) -> str:
    """Require a nonempty ID safe to use as one path segment."""
    value = resource.get("id") if isinstance(resource, dict) else None
    if not isinstance(value, str) or not re.fullmatch(r"[\w:-][\w.:-]*", value):
        fail_request(f"{operation}: missing or invalid ID", 200, None)
    return value


def _named_resources(url: str, headers: dict[str, str], operation: str) -> dict[str, Resource]:
    """Index sibling groups or roles only after validating the entire result."""
    result = {}
    ids = set()
    for resource in _resources(url, headers, operation):
        name = resource.get("name")
        resource_id = _resource_id(resource, operation)
        if not isinstance(name, str) or not name.strip() or name in result or resource_id in ids:
            fail_request(f"{operation}: missing or ambiguous identity", 200, None)
        # Keep the full representation for assignments after validating both identity fields.
        result[name] = cast(Resource, resource)
        ids.add(resource_id)
    return result


def _exact_id(
    url: str, headers: dict[str, str], operation: str, field: str, expected: str
) -> str | None:
    matches = _resources(url, headers, operation)
    if not matches:
        return None
    actual = matches[0].get(field)
    # Keycloak stores and searches usernames in lowercase; client IDs are case-sensitive.
    if field == "username" and isinstance(actual, str):
        actual, expected = actual.lower(), expected.lower()
    if len(matches) != 1 or actual != expected:
        fail_request(f"{operation}: ambiguous or mismatched identity", 200, None)
    return _resource_id(matches[0], operation)


# ── Token ──────────────────────────────────────────────────────────────────


def get_admin_token(base_url: str, username: str, password: str) -> str:
    """Obtain an admin access token from the master realm."""
    token_url = f"{base_url}/realms/master/protocol/openid-connect/token"
    log("Obtaining Keycloak admin access token …")
    body = {
        "client_id": "admin-cli",
        "username": username,
        "password": password,
        "grant_type": "password",
    }
    status, data = request(
        token_url,
        method="POST",
        headers={"Content-Type": "application/x-www-form-urlencoded"},
        body=body,
        form_data=True,
    )
    token = data.get("access_token") if isinstance(data, dict) else None
    if status != 200 or not isinstance(token, str) or not token.strip():
        fail_request("Keycloak admin token request", status, data)

    log("Admin token obtained.")
    return token


# ── Client operations ──────────────────────────────────────────────────────


def find_client_uuid(
    admin_url: str,
    token: str,
    realm: str,
    client_id: str,
) -> str | None:
    """Return None only for a successful, empty exact client search."""
    url = f"{admin_url}/admin/realms/{realm}/clients?{urlencode({'clientId': client_id})}"
    return _exact_id(
        url, {"Authorization": f"Bearer {token}"}, "OIDC client lookup", "clientId", client_id
    )


def client_exists(
    admin_url: str,
    token: str,
    realm: str,
    client_id: str,
) -> tuple[bool, str | None]:
    """Check if an OIDC client already exists.

    Returns ``(exists, uuid)`` where *uuid* is the internal Keycloak UUID
    if found.
    """
    uuid = find_client_uuid(admin_url, token, realm, client_id)
    return (uuid is not None, uuid)


def upsert_client(
    admin_url: str,
    token: str,
    realm: str,
    client_id: str,
    redirect_uris: list[str],
    web_origins: list[str],
    access_type: str = "confidential",
    client_secret: str | None = None,
) -> str:
    """Create or update an OIDC client. Returns the client internal UUID.

    *access_type*: ``"confidential"`` (default, server-side with client secret)
    or ``"public"`` (browser-based, PKCE flow, no client secret).
    *client_secret*: desired caller-owned secret, omitted for clients that do not use one.
    """
    direct_access_grants = (
        os.environ.get("KC_DIRECT_ACCESS_GRANTS_ENABLED", "false").lower() == "true"
    )
    standard_flow = os.environ.get("KC_STANDARD_FLOW_ENABLED", "true").lower() == "true"
    service_accounts = os.environ.get("KC_SERVICE_ACCOUNTS_ENABLED", "false").lower() == "true"
    refresh_token_rotation = (
        os.environ.get("KC_REFRESH_TOKEN_ROTATION_ENABLED", "false").lower() == "true"
    )
    refresh_token_min_lifespan = os.environ.get("KC_REFRESH_TOKEN_MIN_LIFESPAN", "2592000")

    if access_type == "public":
        public_client = True
        authenticator_type = "none"
    else:
        public_client = False
        authenticator_type = "client-secret"

    body: dict[str, object] = {
        "clientId": client_id,
        "enabled": True,
        "protocol": "openid-connect",
        # Stack clients need group-derived realm and AgentGateway client roles
        # in their access tokens. Narrowing this requires explicit role scopes.
        "fullScopeAllowed": True,
        "publicClient": public_client,
        "clientAuthenticatorType": authenticator_type,
        "standardFlowEnabled": standard_flow,
        "directAccessGrantsEnabled": direct_access_grants,
        "serviceAccountsEnabled": service_accounts,
        "redirectUris": redirect_uris,
        "webOrigins": web_origins,
        "attributes": {
            "post.logout.redirect.uris": "##".join(f"{origin}/*" for origin in web_origins),
            "client.use.refresh.tokens": "true",
            "client.refresh.token.rotation.enabled": "true" if refresh_token_rotation else "false",
            "client.refresh.token.minimum.lifespan": refresh_token_min_lifespan,
        },
    }
    if client_secret is not None:
        body["secret"] = client_secret

    url = f"{admin_url}/admin/realms/{realm}/clients"
    token_header = {"Authorization": f"Bearer {token}"}

    exists, uuid = client_exists(admin_url, token, realm, client_id)

    if exists and uuid:
        log("Updating existing OIDC client …")
        update_url = f"{admin_url}/admin/realms/{realm}/clients/{uuid}"
        status, parsed = request(update_url, method="PUT", headers=token_header, body=body)
        if status not in (200, 204):
            fail_request("OIDC client update", status, parsed, client=client_id)
        log("OIDC client updated.")
        return uuid

    log("Creating OIDC client …")
    status, data = request(url, method="POST", headers=token_header, body=body)
    if status != 201:
        fail_request("OIDC client creation", status, data, client=client_id)
    _, uuid = client_exists(admin_url, token, realm, client_id)
    if not uuid:
        log("ERROR: Created OIDC client was not found on readback.")
        debug_identifiers(client=client_id)
        raise SystemExit(1)
    log("OIDC client created.")
    return uuid


def get_client_secret(admin_url: str, token: str, realm: str, uuid: str) -> str:
    """Retrieve the client secret from Keycloak."""
    url = f"{admin_url}/admin/realms/{realm}/clients/{uuid}/client-secret"
    status, data = request(url, headers={"Authorization": f"Bearer {token}"})
    secret = data.get("value") if isinstance(data, dict) else None
    if status != 200 or not isinstance(secret, str) or not secret:
        fail_request("OIDC client secret readback", status, data)
    return secret


def upsert_client_roles(
    admin_url: str,
    token: str,
    realm: str,
    client_uuid: str,
    client_id: str,
    role_names: list[str],
) -> None:
    """Create the client roles declared by the stack when they are absent."""
    if not role_names:
        return
    roles_url = f"{admin_url}/admin/realms/{realm}/clients/{client_uuid}/roles"
    token_header = {"Authorization": f"Bearer {token}"}
    existing = _named_resources(roles_url, token_header, "Client role lookup")
    for role_name in role_names:
        if role_name in existing:
            continue
        status, response = request(
            roles_url,
            method="POST",
            headers={**token_header, "Content-Type": "application/json"},
            body={"name": role_name},
        )
        if status != 201:
            fail_request("Client role creation", status, response, client=client_id, role=role_name)


# ── Realm operations ───────────────────────────────────────────────────────


def realm_exists(admin_url: str, token: str, realm: str) -> bool:
    """Check if a realm already exists by listing all accessible realms."""
    token_header = {"Authorization": f"Bearer {token}"}
    list_url = f"{admin_url}/admin/realms"
    realms = _resources(list_url, token_header, "Realm lookup")
    names = [entry.get("realm") for entry in realms]
    if any(not isinstance(name, str) or not name.strip() for name in names):
        fail_request("Realm lookup: missing name", 200, None)
    if len(set(names)) != len(names):
        fail_request("Realm lookup: ambiguous name", 200, None)
    return realm in names


def upsert_realm_api(admin_url: str, token: str, realm: str) -> None:
    """Idempotently create or update a Keycloak realm with token/session settings."""
    token_header = {"Authorization": f"Bearer {token}"}

    display_name = os.environ.get("KC_REALM_DISPLAY_NAME", "")
    if not display_name:
        log("ERROR: KC_REALM_DISPLAY_NAME environment variable is required but not set.")
        raise SystemExit(1)

    sso_session_max = os.environ.get("KC_SSO_SESSION_MAX_LIFESPAN", "2592000")
    sso_session_idle = os.environ.get("KC_SSO_SESSION_IDLE_TIMEOUT", "86400")
    access_token_lifespan = os.environ.get("KC_ACCESS_TOKEN_LIFESPAN", "900")
    events_expiration = os.environ.get("KC_EVENTS_EXPIRATION", "604800")
    action_token_lifespan = _bounded_action_token_lifespan(
        os.environ.get("KC_ADMIN_ACTION_TOKEN_LIFESPAN", "1800")
    )
    smtp_server = _smtp_server_from_environment()

    realm_body: dict[str, object] = {
        "realm": realm,
        "enabled": True,
        "displayName": display_name,
        "registrationAllowed": False,
        "resetPasswordAllowed": True,
        "rememberMe": True,
        "verifyEmail": smtp_server is not None,
        "loginWithEmailAllowed": True,
        "duplicateEmailsAllowed": False,
        "sslRequired": "external",
        "accessTokenLifespan": int(access_token_lifespan),
        "ssoSessionMaxLifespan": int(sso_session_max),
        "ssoSessionIdleTimeout": int(sso_session_idle),
        # Event logging: route login + admin events to the jboss-logging listener
        # (Keycloak dispatches admin events to the same listeners as login events),
        # so they land in stdout → Fluent Bit → OpenSearch. The listener log level
        # is configured server-side via KC_SPI_EVENTS_LISTENER_JBOSS_LOGGING_*.
        "eventsEnabled": True,
        "eventsListeners": ["jboss-logging"],
        "eventsExpiration": int(events_expiration),
        "adminEventsEnabled": True,
        "adminEventsDetailsEnabled": True,
        "actionTokenGeneratedByAdminLifespan": action_token_lifespan,
        "smtpServer": smtp_server or {},
    }
    for env_name, field in (
        ("KC_REALM_LOGIN_THEME", "loginTheme"),
        ("KC_REALM_EMAIL_THEME", "emailTheme"),
    ):
        theme = os.environ.get(env_name)
        if theme is not None:
            if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]*", theme) or ".." in theme:
                log(f"ERROR: {env_name} must be a non-empty, safe theme directory name.")
                raise SystemExit(1)
            realm_body[field] = theme

    if realm_exists(admin_url, token, realm):
        log("Updating existing realm settings …")
        update_url = f"{admin_url}/admin/realms/{realm}"
        status, parsed = request(update_url, method="PUT", headers=token_header, body=realm_body)
        if status not in (200, 204):
            fail_request("Realm update", status, parsed)
        log("Realm updated.")
        return

    log("Creating realm …")
    create_url = f"{admin_url}/admin/realms"
    status, parsed = request(create_url, method="POST", headers=token_header, body=realm_body)
    if status != 201:
        fail_request("Realm creation", status, parsed)
    log("Realm created.")


def _bounded_action_token_lifespan(value: str) -> int:
    """Require a short but usable lifespan for administrator-issued action links."""
    try:
        lifespan = int(value)
    except ValueError:
        log("ERROR: KC_ADMIN_ACTION_TOKEN_LIFESPAN must be an integer number of seconds.")
        raise SystemExit(1) from None
    if not 300 <= lifespan <= 3600:
        log("ERROR: KC_ADMIN_ACTION_TOKEN_LIFESPAN must be between 300 and 3600 seconds.")
        raise SystemExit(1)
    return lifespan


def _enabled_environment(name: str) -> bool:
    """Read a strict boolean environment setting without accepting typos."""
    value = os.environ.get(name, "false").lower()
    if value in ("true", "1", "yes"):
        return True
    if value in ("false", "0", "no"):
        return False
    log(f"ERROR: {name} must be a boolean.")
    raise SystemExit(1)


def _smtp_server_from_environment() -> dict[str, str] | None:
    """Build Keycloak's string-valued SMTP representation when SMTP is enabled."""
    if not _enabled_environment("KC_SMTP_ENABLED"):
        return None
    values = {
        "host": os.environ.get("KC_SMTP_HOST", "").strip(),
        "port": os.environ.get("KC_SMTP_PORT", "").strip(),
        "from": os.environ.get("KC_SMTP_FROM", "").strip(),
        "user": os.environ.get("KC_SMTP_USERNAME", "").strip(),
        "password": os.environ.get("KC_SMTP_PASSWORD", "").strip(),
    }
    if any(not value for value in values.values()):
        log("ERROR: Enabled SMTP requires host, port, sender, username, and password.")
        raise SystemExit(1)
    try:
        port = int(values["port"])
    except ValueError:
        log("ERROR: KC_SMTP_PORT must be an integer.")
        raise SystemExit(1) from None
    if not 1 <= port <= 65535:
        log("ERROR: KC_SMTP_PORT must be between 1 and 65535.")
        raise SystemExit(1)
    ssl = _enabled_environment("KC_SMTP_SSL")
    starttls = _enabled_environment("KC_SMTP_STARTTLS")
    if ssl == starttls:
        log("ERROR: Enabled SMTP requires exactly one of KC_SMTP_SSL or KC_SMTP_STARTTLS.")
        raise SystemExit(1)
    return {
        **values,
        "port": str(port),
        "auth": "true",
        "ssl": str(ssl).lower(),
        "starttls": str(starttls).lower(),
    }


def _exact_user_search_url(admin_url: str, realm: str, username: str) -> str:
    """Return the encoded exact-username search URL used by user operations."""
    query = urlencode({"username": username, "exact": "true"})
    return f"{admin_url}/admin/realms/{realm}/users?{query}"


# ── Audience mapper (new) ──────────────────────────────────────────────────


def add_audience_mapper(
    admin_url: str,
    token: str,
    realm: str,
    client_uuid: str,
    audience: str,
) -> None:
    """Ensure an OIDC audience protocol mapper exists on a client.

    This ensures the specified *audience* appears in the ``aud`` claim of
    access tokens issued for this client.
    """
    url = f"{admin_url}/admin/realms/{realm}/clients/{client_uuid}/protocol-mappers/models"
    headers = {"Authorization": f"Bearer {token}"}

    def has_mapper() -> bool:
        found = False
        for mapper in _resources(url, headers, "Audience mapper lookup"):
            kind = mapper.get("protocolMapper")
            if not isinstance(kind, str) or not kind.strip():
                fail_request("Audience mapper lookup: missing mapper type", 200, None)
            if kind != "oidc-audience-mapper":
                continue
            config = mapper.get("config")
            if not isinstance(config, dict):
                fail_request("Audience mapper lookup: invalid configuration", 200, None)
            target = config.get("included.client.audience")
            if target is None and config.get("included.custom.audience"):
                continue
            if not isinstance(target, str) or not target.strip():
                fail_request("Audience mapper lookup: invalid audience", 200, None)
            if target == audience:
                if found:
                    fail_request("Audience mapper lookup: ambiguous audience", 200, None)
                found = True
        return found

    if has_mapper():
        log("Audience mapper already exists.")
        return

    mapper_body: dict[str, object] = {
        "name": f"audience-{audience}",
        "protocol": "openid-connect",
        "protocolMapper": "oidc-audience-mapper",
        "config": {
            "included.client.audience": audience,
            "id.token.claim": "false",
            "access.token.claim": "true",
        },
    }
    log("Adding audience mapper …")
    status, data = request(
        url,
        method="POST",
        headers=headers,
        body=mapper_body,
    )
    if status == 201:
        log("Audience mapper created.")
        return

    # Accept a concurrent creation only after confirming the exact mapper.
    if status == 409 and has_mapper():
        log("Audience mapper already exists.")
        return

    fail_request("Audience mapper creation", status, data)


# ── Service account role assignment (new) ─────────────────────────────────


def _service_account_id(admin_url: str, token: str, realm: str, client_uuid: str) -> str:
    url = f"{admin_url}/admin/realms/{realm}/clients/{client_uuid}/service-account-user"
    status, data = request(url, headers={"Authorization": f"Bearer {token}"})
    if status != 200:
        fail_request("Service account lookup", status, data)
    return _resource_id(data, "Service account lookup")


def assign_service_account_role(
    admin_url: str,
    token: str,
    realm: str,
    client_uuid: str,
    role_client_id: str,
    role_name: str,
) -> None:
    """Assign a client-level role from *role_client_id* to the client's
    service account user.

    For example, to assign ``view-users`` from the ``realm-management``
    client to the ``keycloack_api_key_bridge`` client's service account::

        assign_service_account_role(
            admin_url, token, realm, apikey_manager_uuid,
            "realm-management", "view-users",
        )
    """
    # 1. Find the service account user
    sa_user_id = _service_account_id(admin_url, token, realm, client_uuid)

    # 2. Find the role client
    role_client_uuid = find_client_uuid(admin_url, token, realm, role_client_id)
    if not role_client_uuid:
        log("ERROR: Service account role client not found.")
        debug_identifiers(client=role_client_id)
        raise SystemExit(1)

    # 3. Find the role by name
    roles_url = f"{admin_url}/admin/realms/{realm}/clients/{role_client_uuid}/roles"
    headers = {"Authorization": f"Bearer {token}"}
    target_role = _named_resources(roles_url, headers, "Client role lookup").get(role_name)

    if not target_role:
        log("ERROR: Required client role not found for service account.")
        debug_identifiers(client=role_client_id, role=role_name)
        raise SystemExit(1)

    # 4. Assign the role
    assign_url = (
        f"{admin_url}/admin/realms/{realm}/users/{sa_user_id}/role-mappings"
        f"/clients/{role_client_uuid}"
    )
    log("Assigning client role to service account …")
    status, data = request(
        assign_url,
        method="POST",
        headers=headers,
        body=[target_role],
    )
    if status not in (200, 204):
        fail_request("Service account client role assignment", status, data, role=role_name)
    assigned_roles = _resources(assign_url, headers, "Service account client role readback")
    if not any(role.get("id") == target_role["id"] for role in assigned_roles):
        log("ERROR: Could not verify service account client role assignment.")
        debug_identifiers(role=role_name)
        raise SystemExit(1)
    log("Service account client role assignment verified.")


# ── Service account realm role assignment (new) ───────────────────────────


def assign_service_account_realm_roles(
    admin_url: str,
    token: str,
    realm: str,
    client_uuid: str,
    role_names: list[str],
) -> None:
    """Assign realm-level roles to a client's service account user.

    For example, to assign ``api-key-admin`` to the
    ``keycloak-api-key-bridge`` service account::

        assign_service_account_realm_roles(
            admin_url, token, realm, bridge_client_uuid,
            ["api-key-admin"],
        )
    """
    # 1. Find the service account user
    sa_user_id = _service_account_id(admin_url, token, realm, client_uuid)

    # 2. Fetch existing realm roles
    list_url = f"{admin_url}/admin/realms/{realm}/roles"
    headers = {"Authorization": f"Bearer {token}"}
    roles = _named_resources(list_url, headers, "Realm role lookup")

    # 3. Find target roles
    missing = set(role_names) - roles.keys()
    if missing:
        log(f"ERROR: {len(missing)} required realm role(s) not found for service account.")
        debug_identifiers(role=min(missing))
        raise SystemExit(1)
    target_roles = [role for name, role in roles.items() if name in role_names]

    # 4. Assign the roles to the service account user
    assign_url = f"{admin_url}/admin/realms/{realm}/users/{sa_user_id}/role-mappings/realm"
    log(f"Assigning {len(target_roles)} realm role(s) to service account …")
    status, data = request(
        assign_url,
        method="POST",
        headers=headers,
        body=target_roles,
    )
    if status not in (200, 204):
        fail_request("Service account realm role assignment", status, data)
    assigned = _named_resources(assign_url, headers, "Service account realm role readback")
    if not set(role_names).issubset(assigned):
        log("ERROR: Could not verify service account realm role assignments.")
        raise SystemExit(1)
    log("Service account realm role assignments verified.")


# ── Composite roles (client-level roles as composites of a realm role) ────


class _Composite(TypedDict):
    id: str
    name: str
    containerId: str
    clientRole: bool


def _composites(url: str, headers: dict[str, str]) -> list[_Composite]:
    """Roles in different containers can legitimately share a name."""
    roles = _resources(url, headers, "Composite role lookup")
    ids = set()
    names = set()
    for role in roles:
        role_id = _resource_id(role, "Composite role lookup")
        name, container = role.get("name"), role.get("containerId")
        if (
            not isinstance(name, str)
            or not name.strip()
            or not isinstance(container, str)
            or not container.strip()
            or not isinstance(role.get("clientRole"), bool)
            or role_id in ids
            or (container, name) in names
        ):
            fail_request("Composite role lookup: incomplete or ambiguous identity", 200, None)
        ids.add(role_id)
        names.add((container, name))
    # All four identity and ownership fields were checked before returning any role.
    return cast(list[_Composite], roles)


def upsert_composite_roles_api(
    admin_url: str,
    token: str,
    realm: str,
    parent_role_name: str,
    client_id: str,
    client_role_names: list[str],
) -> None:
    """Idempotently add client-level roles from *client_id* as composites of
    a parent realm role.

    For example, to add ``view-users``, ``query-users``, ``view-clients``, and
    ``view-realm`` from the ``realm-management`` client as composites of the
    ``keycloak-admin`` realm role::

        upsert_composite_roles_api(
            admin_url, token, realm,
            parent_role_name="keycloak-admin",
            client_id="realm-management",
            client_role_names=["view-users", "query-users", "view-clients", "view-realm"],
        )
    """
    token_header = {"Authorization": f"Bearer {token}"}

    # 1. Look up the client UUID
    client_uuid = find_client_uuid(admin_url, token, realm, client_id)
    if not client_uuid:
        log("ERROR: Composite role client not found.")
        debug_identifiers(client=client_id)
        raise SystemExit(1)

    # 2. Look up the parent realm role. The chart normally serializes this after
    #    role creation, but a short bounded retry tolerates Keycloak propagation.
    role_url = f"{admin_url}/admin/realms/{realm}/roles/{quote(parent_role_name, safe='')}"
    max_attempts = 60
    for attempt in range(1, max_attempts + 1):
        status, role_data = request(role_url, method="GET", headers=token_header)
        if status != 404 or attempt == max_attempts:
            break
        log(f"Parent realm role not ready (HTTP 404, attempt {attempt}/{max_attempts}).")
        time.sleep(5)
    if (
        status != 200
        or not isinstance(role_data, dict)
        or role_data.get("name") != parent_role_name
        or role_data.get("clientRole") is not False
    ):
        fail_request("Parent realm role lookup", status, role_data, role=parent_role_name)
    parent_role_id = _resource_id(role_data, "Parent realm role lookup")

    # 3. Fetch existing composites of the parent realm role
    composites_url = f"{admin_url}/admin/realms/{realm}/roles-by-id/{parent_role_id}/composites"
    existing_composites = _composites(composites_url, token_header)
    existing_composite_ids = {c["id"] for c in existing_composites}
    log(f"Parent role currently has {len(existing_composite_ids)} composite(s).")

    # 4. Build the desired set of composite IDs for the given client
    desired_roles: dict[str, str] = {}

    roles_url = f"{admin_url}/admin/realms/{realm}/clients/{client_uuid}/roles"
    for role_name in client_role_names:
        role_detail_url = f"{roles_url}/{quote(role_name, safe='')}"
        status, role_detail = request(role_detail_url, method="GET", headers=token_header)
        if (
            status != 200
            or not isinstance(role_detail, dict)
            or role_detail.get("name") != role_name
            or role_detail.get("clientRole") is not True
            or role_detail.get("containerId") != client_uuid
        ):
            fail_request("Composite client role lookup", status, role_detail, role=role_name)
        role_id = _resource_id(role_detail, "Composite client role lookup")
        if role_id in desired_roles:
            fail_request("Composite client role lookup: ambiguous ID", 200, None)
        desired_roles[role_id] = role_name
    desired_ids = set(desired_roles)

    # 5. Remove composites that belong to this client but are NOT in the desired set
    to_remove = []
    for role in existing_composites:
        if role["containerId"] != client_uuid:
            if role["id"] in desired_ids:
                fail_request("Composite role lookup: unexpected role owner", 200, None)
            continue
        desired = desired_roles.get(role["id"])
        if not role["clientRole"] or (desired is not None and desired != role["name"]):
            fail_request("Composite role lookup: inconsistent client role", 200, None)
        if desired is None:
            if role["name"] in client_role_names:
                fail_request("Composite role lookup: inconsistent role ID", 200, None)
            to_remove.append(role)
    if to_remove:
        log(f"Removing {len(to_remove)} stale composite(s) …")
        status, del_data = request(
            composites_url,
            method="DELETE",
            headers={**token_header, "Content-Type": "application/json"},
            body=to_remove,
        )
        if status in (200, 204):
            log("Stale composites removed.")
        else:
            fail_request("Stale composite removal", status, del_data, role=parent_role_name)

    # 6. Add composites that are desired but not yet present
    for role_id, role_name in desired_roles.items():
        if role_id in existing_composite_ids:
            continue

        log("Adding missing composite role …")
        composite_body = [
            {
                "id": role_id,
                "clientRole": True,
                "containerId": client_uuid,
            }
        ]
        status, add_data = request(
            composites_url,
            method="POST",
            headers={**token_header, "Content-Type": "application/json"},
            body=composite_body,
        )
        if status not in (200, 204):
            fail_request("Composite role assignment", status, add_data, role=role_name)

    actual_ids = {
        role["id"]
        for role in _composites(composites_url, token_header)
        if role["containerId"] == client_uuid and role["clientRole"]
    }
    if actual_ids != desired_ids:
        log("ERROR: Client composite roles did not converge.")
        debug_identifiers(role=parent_role_name)
        raise SystemExit(1)


# ── Realm authorization ────────────────────────────────────────────────────


def upsert_realm_roles_api(
    admin_url: str,
    token: str,
    realm: str,
    role_names: list[str],
) -> None:
    """Idempotently create realm-level roles in Keycloak.

    Checks each role by name; creates it if missing, skips if it already
    exists.  This is safe to re-run — it never duplicates roles.
    """
    token_header = {"Authorization": f"Bearer {token}"}

    # Fetch existing realm roles
    list_url = f"{admin_url}/admin/realms/{realm}/roles"
    existing_names = _named_resources(list_url, token_header, "Realm role lookup")

    for role_name in role_names:
        if role_name in existing_names:
            continue

        log("Creating missing realm role …")
        status, data = request(
            list_url,
            method="POST",
            headers=token_header,
            body={"name": role_name},
        )
        if status != 201:
            fail_request("Realm role creation", status, data, role=role_name)

    actual_names = _named_resources(list_url, token_header, "Realm role readback")
    if not set(role_names).issubset(actual_names):
        log("ERROR: Realm role creation did not converge.")
        raise SystemExit(1)


def upsert_realm_role_composites_api(
    admin_url: str,
    token: str,
    realm: str,
    role_composites: dict[str, list[str]],
    owned_roles: dict[str, list[str]] | None = None,
) -> None:
    """Reconcile composites; optionally replace only explicitly owned realm children."""
    if owned_roles is not None:
        if not isinstance(owned_roles, dict) or any(
            not isinstance(parent, str)
            or parent not in role_composites
            or not isinstance(names, list)
            or not names
            or any(not isinstance(name, str) or not name for name in names)
            or len(set(names)) != len(names)
            or not set(role_composites[parent]).issubset(names)
            for parent, names in owned_roles.items()
        ):
            log(
                "ERROR: Composite ownership must list unique roles for declared parents "
                "and include every desired child."
            )
            raise SystemExit(1)
    token_header = {"Authorization": f"Bearer {token}"}
    status, realm_data = request(
        f"{admin_url}/admin/realms/{realm}", method="GET", headers=token_header
    )
    if status != 200 or not isinstance(realm_data, dict) or realm_data.get("realm") != realm:
        fail_request("Realm lookup for composite ownership", status, realm_data)
    realm_id = _resource_id(realm_data, "Realm lookup for composite ownership")
    roles_url = f"{admin_url}/admin/realms/{realm}/roles"
    role_map = _named_resources(roles_url, token_header, "Realm role lookup")
    if owned_roles is not None:
        missing_owned = {
            name for names in owned_roles.values() for name in names if name not in role_map
        }
        if missing_owned:
            log("ERROR: Composite ownership references a missing realm role.")
            raise SystemExit(1)
    for parent_name, child_names in role_composites.items():
        parent = role_map.get(parent_name)
        if parent is None:
            log("ERROR: Composite parent realm role does not exist.")
            debug_identifiers(role=parent_name)
            raise SystemExit(1)

        missing = sorted(set(child_names) - role_map.keys())
        if missing:
            log(f"ERROR: {len(missing)} composite child realm role(s) do not exist.")
            debug_identifiers(role=missing[0])
            raise SystemExit(1)

        composites_url = f"{admin_url}/admin/realms/{realm}/roles-by-id/{parent['id']}/composites"
        current = _composites(composites_url, token_header)

        desired_names = set(child_names)
        current_realm_roles = [
            role
            for role in current
            if role.get("clientRole") is False and role.get("containerId") == realm_id
        ]
        parent_owned = owned_roles.get(parent_name) if owned_roles is not None else None
        if any(
            role["clientRole"]
            or role["containerId"] != realm_id
            or role["id"] != role_map.get(role["name"], {}).get("id")
            for role in current
            if role["containerId"] == realm_id
            or (parent_owned is not None and role["name"] in parent_owned)
        ):
            log("ERROR: Owned composite readback does not match the declared realm role.")
            raise SystemExit(1)
        stale = [
            role
            for role in current_realm_roles
            if role.get("name") not in desired_names
            and (parent_owned is None or role.get("name") in parent_owned)
        ]
        if stale:
            status, response = request(
                composites_url,
                method="DELETE",
                headers={**token_header, "Content-Type": "application/json"},
                body=stale,
            )
            if status not in (200, 204):
                fail_request("Stale realm composite removal", status, response, role=parent_name)

        current_ids = {role.get("id") for role in current_realm_roles}
        missing_roles = [
            role_map[name] for name in child_names if role_map[name]["id"] not in current_ids
        ]
        if missing_roles:
            status, response = request(
                composites_url,
                method="POST",
                headers={**token_header, "Content-Type": "application/json"},
                body=missing_roles,
            )
            if status not in (200, 204):
                fail_request("Realm composite assignment", status, response, role=parent_name)


def _group_segments(path: str) -> list[str]:
    if not isinstance(path, str) or not path.startswith("/") or path == "/":
        log("ERROR: Group path must be an absolute non-root path.")
        raise SystemExit(1)
    segments = path[1:].split("/")
    if not all(segments):
        log("ERROR: Group path contains an empty segment.")
        raise SystemExit(1)
    return segments


def _find_or_create_group_path(
    admin_url: str,
    token: str,
    realm: str,
    path: str,
    *,
    create: bool = True,
) -> str:
    """Return the ID for *path*, creating its missing hierarchy in order."""
    token_header = {"Authorization": f"Bearer {token}"}
    parent_id: str | None = None
    for segment in _group_segments(path):
        if parent_id is None:
            groups_url = (
                f"{admin_url}/admin/realms/{realm}/groups?briefRepresentation=false&max=1000"
            )
        else:
            groups_url = f"{admin_url}/admin/realms/{realm}/groups/{parent_id}/children?max=1000"
        groups = _named_resources(groups_url, token_header, "Group lookup")
        existing = groups.get(segment)
        if existing is None:
            if len(groups) >= 1000:
                log("ERROR: Group lookup reached its page limit; absence is unconfirmed.")
                debug_identifiers(group=path)
                raise SystemExit(1)
            if not create:
                log("ERROR: Required Keycloak group does not exist.")
                debug_identifiers(group=path)
                raise SystemExit(1)
            create_url = (
                f"{admin_url}/admin/realms/{realm}/groups"
                if parent_id is None
                else f"{admin_url}/admin/realms/{realm}/groups/{parent_id}/children"
            )
            status, response = request(
                create_url,
                method="POST",
                headers={**token_header, "Content-Type": "application/json"},
                body={"name": segment},
            )
            if status not in (201, 204, 409):
                fail_request("Keycloak group creation", status, response, group=path)
            existing = _named_resources(groups_url, token_header, "Group readback").get(segment)
            if existing is None:
                log("ERROR: Created group was not found on readback.")
                debug_identifiers(group=path)
                raise SystemExit(1)
        parent_id = existing["id"]
    if parent_id is None:
        log("ERROR: Group path has no segments.")
        raise SystemExit(1)
    return parent_id


@dataclass(frozen=True)
class _GroupGrants:
    realm: list[str]
    clients: dict[str, list[str]]


def _group_roles(
    group_path: str, kind: str, value: object, role_map: dict[str, Resource]
) -> list[str]:
    if not isinstance(value, list) or not all(isinstance(name, str) and name for name in value):
        log(f"ERROR: Group {kind} roles must be a list of role names.")
        debug_identifiers(group=group_path)
        raise SystemExit(1)
    missing = sorted(set(value) - role_map.keys())
    if missing:
        log(f"ERROR: {len(missing)} configured group {kind} role(s) do not exist.")
        debug_identifiers(group=group_path, role=missing[0])
        raise SystemExit(1)
    # Membership in the checked role catalog and the string check above cover every element.
    return cast(list[str], value)


def _reconcile_group_role_mappings(
    token: str,
    url: str,
    group_path: str,
    kind: str,
    role_map: dict[str, Resource],
    managed_role_names: set[str],
    desired_role_names: list[str],
) -> None:
    """Reconcile the stack-managed role mappings of one Keycloak group."""
    token_header = {"Authorization": f"Bearer {token}"}
    current = _named_resources(url, token_header, f"Group {kind} role mapping lookup")
    if any(
        role["id"] != role_map.get(name, {}).get("id")
        for name, role in current.items()
        if name in managed_role_names
    ):
        log(f"ERROR: Group {kind} role mapping does not match the role catalog.")
        debug_identifiers(group=group_path)
        raise SystemExit(1)

    desired_names = set(desired_role_names)
    stale = [
        role
        for name, role in current.items()
        if name in managed_role_names and name not in desired_names
    ]
    if stale:
        status, response = request(
            url,
            method="DELETE",
            headers={**token_header, "Content-Type": "application/json"},
            body=stale,
        )
        if status not in (200, 204):
            fail_request(f"Stale group {kind} role removal", status, response, group=group_path)

    missing_roles = [role_map[name] for name in desired_role_names if name not in current]
    if missing_roles:
        status, response = request(
            url,
            method="POST",
            headers={**token_header, "Content-Type": "application/json"},
            body=missing_roles,
        )
        if status not in (200, 204):
            fail_request(f"Group {kind} role assignment", status, response, group=group_path)


def upsert_groups_api(
    admin_url: str,
    token: str,
    realm: str,
    groups: Mapping[str, Mapping[str, object]],
    managed_realm_role_names: set[str],
) -> None:
    """Create configured groups and reconcile their realm and client-role mappings."""
    token_header = {"Authorization": f"Bearer {token}"}
    roles_url = f"{admin_url}/admin/realms/{realm}/roles"
    realm_role_map = _named_resources(roles_url, token_header, "Realm role lookup")

    # Validate the entire selection before creating groups or removing any grants.
    client_role_maps: dict[str, tuple[str, dict[str, Resource]]] = {}
    grants: dict[str, _GroupGrants] = {}
    for path, definition in groups.items():
        _group_segments(path)
        realm_roles = _group_roles(path, "realm", definition.get("realmRoles", []), realm_role_map)
        client_roles = definition.get("clientRoles", {})
        if not isinstance(client_roles, dict):
            log("ERROR: Group clientRoles must be a mapping of client IDs to role lists.")
            raise SystemExit(1)
        clients = {}
        for client_id, names in client_roles.items():
            if not isinstance(client_id, str) or not client_id.strip():
                log("ERROR: Group clientRoles contains an invalid client ID.")
                raise SystemExit(1)
            if client_id not in client_role_maps:
                client_uuid = find_client_uuid(admin_url, token, realm, client_id)
                if client_uuid is None:
                    log("ERROR: Client configured for group roles does not exist.")
                    debug_identifiers(client=client_id)
                    raise SystemExit(1)
                roles_url = f"{admin_url}/admin/realms/{realm}/clients/{client_uuid}/roles"
                client_role_maps[client_id] = (
                    client_uuid,
                    _named_resources(roles_url, token_header, "Group client role lookup"),
                )
            _, catalog = client_role_maps[client_id]
            clients[client_id] = _group_roles(path, "client", names, catalog)
        grants[path] = _GroupGrants(realm_roles, clients)

    group_ids = {
        path: _find_or_create_group_path(admin_url, token, realm, path)
        for path in sorted(grants, key=lambda value: (value.count("/"), value))
    }
    for path, grant in grants.items():
        group_id = group_ids[path]
        _reconcile_group_role_mappings(
            token,
            f"{admin_url}/admin/realms/{realm}/groups/{group_id}/role-mappings/realm",
            path,
            "realm",
            realm_role_map,
            managed_realm_role_names,
            grant.realm,
        )
        for client_id, client_role_names in grant.clients.items():
            client_uuid, client_role_map = client_role_maps[client_id]
            _reconcile_group_role_mappings(
                token,
                f"{admin_url}/admin/realms/{realm}/groups/{group_id}/role-mappings/clients/{client_uuid}",
                path,
                "client",
                client_role_map,
                set(client_role_map),
                client_role_names,
            )


def assign_user_groups_api(
    admin_url: str,
    token: str,
    realm: str,
    user_id: str,
    username: str,
    group_paths: list[str],
) -> None:
    """Add a user to configured groups without granting direct roles."""
    token_header = {"Authorization": f"Bearer {token}"}
    for path in group_paths:
        group_id = _find_or_create_group_path(admin_url, token, realm, path, create=False)
        membership_url = f"{admin_url}/admin/realms/{realm}/users/{user_id}/groups/{group_id}"
        status, response = request(membership_url, method="PUT", headers=token_header)
        if status != 204:
            fail_request("User group assignment", status, response, account=username, group=path)


# ── User operations ────────────────────────────────────────────────────────


def upsert_user_api(
    admin_url: str,
    token: str,
    realm: str,
    username: str,
    email: str,
    first_name: str,
    last_name: str,
    group_paths: list[str],
    required_actions: list[str],
) -> None:
    """Idempotently create or update a user and add it to access groups.

    Searches for the user by *username* and creates or updates it.
    If the user does not exist, creates it without a password and applies
    *required_actions*. Existing users retain their credential, verification,
    and completed-action state while their profile is updated.

    The caller supplies access-group paths rather than direct role names so
    application authorization remains based on group-derived role claims.
    """
    token_header = {"Authorization": f"Bearer {token}"}

    # ── Look up user by username ───────────────────────────────────────
    search_url = _exact_user_search_url(admin_url, realm, username)
    user_id = _exact_id(search_url, token_header, "User lookup", "username", username)
    if user_id is None:
        # ── User does not exist — create ───────────────────────────────
        log("Creating missing user …")
        create_url = f"{admin_url}/admin/realms/{realm}/users"
        user_body: dict[str, object] = {
            "username": username,
            "email": email,
            "firstName": first_name,
            "lastName": last_name,
            "enabled": True,
            "emailVerified": False,
            "requiredActions": required_actions,
        }
        status, data = request(
            create_url,
            method="POST",
            headers={**token_header, "Content-Type": "application/json"},
            body=user_body,
        )
        if status != 201:
            fail_request("User creation", status, data, account=username)
        log("User created without credentials.")

        # Re-fetch to get the new user's ID
        user_id = _exact_id(search_url, token_header, "User readback", "username", username)
        if user_id is None:
            log("ERROR: Could not re-fetch newly created user.")
            debug_identifiers(account=username)
            raise SystemExit(1)
    else:
        # ── User exists ────────────────────────────────────────────────
        log("Updating existing user profile …")
        update_url = f"{admin_url}/admin/realms/{realm}/users/{user_id}"
        update_body = {
            "email": email,
            "firstName": first_name,
            "lastName": last_name,
        }
        status, data = request(
            update_url,
            method="PUT",
            headers={**token_header, "Content-Type": "application/json"},
            body=update_body,
        )
        if status != 204:
            fail_request("User profile update", status, data, account=username)
        log("User profile updated.")

    assign_user_groups_api(admin_url, token, realm, user_id, username, group_paths)


def send_user_actions_email_api(
    admin_url: str,
    token: str,
    realm: str,
    username: str,
    lifespan: int,
) -> None:
    """Send the user's remaining required actions in one short-lived email."""
    lifespan = _bounded_action_token_lifespan(str(lifespan))
    token_header = {"Authorization": f"Bearer {token}"}
    search_url = _exact_user_search_url(admin_url, realm, username)
    user_id = _exact_id(search_url, token_header, "Action email user lookup", "username", username)
    if user_id is None:
        log("ERROR: Action email recipient not found.")
        debug_identifiers(account=username)
        raise SystemExit(1)
    user_url = f"{admin_url}/admin/realms/{realm}/users/{user_id}"
    status, user = request(user_url, method="GET", headers=token_header)
    if status != 200 or not isinstance(user, dict) or user.get("id") != user_id:
        fail_request("Required actions lookup", status, user, account=username)
    actions = user.get("requiredActions", [])
    if not isinstance(actions, list) or not all(isinstance(action, str) for action in actions):
        fail_request("Required actions validation", status, user, account=username)
    if not actions:
        log("ERROR: User has no remaining required actions.")
        debug_identifiers(account=username)
        raise SystemExit(1)
    email_url = f"{user_url}/execute-actions-email?{urlencode({'lifespan': lifespan})}"
    status, data = request(
        email_url,
        method="PUT",
        headers={**token_header, "Content-Type": "application/json"},
        body=actions,
    )
    if status != 204:
        fail_request("Required-action email delivery", status, data, account=username)
    log("Sent required-action email.")
