"""Converge a browser OIDC client with explicit realm and gateway role scopes."""

import contextlib
import json
import os
import re
import sys
from typing import Any, cast
from urllib.parse import quote, urlsplit

from k8s_stack_tooling.api.http import request
from k8s_stack_tooling.api.keycloak import get_admin_token, get_client_secret

RESERVED_CLIENT_IDS = frozenset(
    {
        "agentgateway",
        "studio",
        "keycloak-api-key-bridge",
        "account",
        "account-console",
        "admin-cli",
        "broker",
        "realm-management",
        "security-admin-console",
    }
)


class ScopeDriftError(RuntimeError):
    """A successful read established a configuration mismatch, not an API outage."""


def checked_resources(data: object, kind: str, *, named: bool = True) -> list[dict[str, Any]]:
    """Validate all identities before using a list to add or remove grants."""
    if not isinstance(data, list):
        raise RuntimeError(f"Invalid {kind} lookup")
    ids, names = set(), set()
    for item in data:
        if not isinstance(item, dict):
            raise RuntimeError(f"Invalid {kind} lookup")
        key = item.get("id")
        if not isinstance(key, str) or not key.strip() or key in ids:
            raise RuntimeError(f"Invalid or ambiguous {kind} ID")
        ids.add(key)
        if named:
            name = item.get("name")
            if not isinstance(name, str) or not name.strip() or name in names:
                raise RuntimeError(f"Invalid or ambiguous {kind} name")
            names.add(name)
    # Each entry was checked above; JSON object keys are strings.
    return cast(list[dict[str, Any]], data)


def checked_mappings(data: object) -> dict[str, Any]:
    if not isinstance(data, dict):
        raise RuntimeError("Invalid role mapping lookup")
    realms = checked_resources(data.get("realmMappings", []), "realm role")
    clients = data.get("clientMappings", {})
    if not isinstance(clients, dict):
        raise RuntimeError("Invalid client mapping lookup")
    for client in checked_resources(list(clients.values()), "mapped client", named=False):
        checked_resources(client.get("mappings"), "client role")
    return {"realmMappings": realms, "clientMappings": clients}


def validate_browser_url(value: str, *, origin: bool = False, public_redirect: bool = False):
    if public_redirect and value == "http://127.0.0.1/callback":
        return
    parsed = urlsplit(value)
    if (
        parsed.scheme != "https"
        or not parsed.hostname
        or parsed.username is not None
        or parsed.password is not None
        or "#" in value
        or any(c.isspace() or c in "*\\" for c in value)
        or (origin and (parsed.path or parsed.query))
    ):
        raise ValueError("Invalid OIDC browser URL")
    _ = parsed.port


def browser_urls(
    plural: str,
    singular: str,
    *,
    origin: bool = False,
    public_redirect: bool = False,
    allow_empty: bool = False,
) -> list[str]:
    values = json.loads(os.environ[plural]) if plural in os.environ else [os.environ[singular]]
    if (
        not isinstance(values, list)
        or (not values and not allow_empty)
        or any(not isinstance(v, str) for v in values)
    ):
        raise ValueError("Invalid OIDC browser URL list")
    if len(set(values)) != len(values):
        raise ValueError("Duplicate OIDC browser URL")
    for value in values:
        validate_browser_url(value, origin=origin, public_redirect=public_redirect)
    return values


def reconcile() -> None:
    base, realm = os.environ["KC_INTERNAL_URL"], os.environ["KC_REALM"]
    client_id = os.environ["KC_CLIENT_ID"]
    client_type = os.environ.get("KC_CLIENT_TYPE", "confidential")
    if client_type not in ("confidential", "public"):
        raise ValueError("Invalid OIDC client type")
    if client_type != os.environ.get("KC_APPROVED_CLIENT_TYPE", "confidential"):
        raise ValueError("Unapproved OIDC client type")
    public = client_type == "public"
    reader = client_id == "request-capture-reader"
    secret = os.environ.get("KC_CLIENT_SECRET", "")
    if public and secret:
        raise ValueError("Public OIDC clients must not supply a secret")
    if not public and not secret:
        raise ValueError("Missing client secret")
    if client_id in RESERVED_CLIENT_IDS:
        raise ValueError("Reserved platform OIDC client ID")
    if not re.fullmatch(r"[a-z][a-z0-9-]*", client_id):
        raise ValueError("Invalid OIDC client ID")
    role_names = json.loads(os.environ["KC_REALM_ROLE_SCOPE"])
    audiences = json.loads(os.environ.get("KC_CLIENT_AUDIENCES", "[]"))
    gateway_roles = json.loads(os.environ.get("KC_GATEWAY_ROLE_SCOPE", "[]"))
    for names, pattern, label in (
        (role_names, r"[a-z][a-z0-9:-]*", "realm-role scope"),
        (audiences, r"[a-z][a-z0-9-]*", "audiences"),
        (gateway_roles, r"[a-z][A-Za-z0-9:._/-]{0,255}", "gateway-role scope"),
    ):
        if (
            not isinstance(names, list)
            or any(not isinstance(name, str) or not re.fullmatch(pattern, name) for name in names)
            or len(set(names)) != len(names)
        ):
            raise ValueError("Invalid OIDC " + label)
    if reader and (not public or role_names or audiences or gateway_roles):
        raise ValueError("Capture reader requires a role-free public client without audiences")
    if not reader and not role_names:
        raise ValueError("Invalid OIDC realm-role scope")
    if gateway_roles and "agentgateway" not in audiences:
        raise ValueError("Gateway role scope requires the gateway audience")
    claim = os.environ["KC_ROLE_CLAIM"]
    if not re.fullmatch(r"[a-z][a-z0-9_]*(?:\.[a-z][a-z0-9_]*)?", claim):
        raise ValueError("Invalid OIDC role claim")
    if claim.split(".")[0] in {"sub", "aud", "azp", "iss", "exp", "iat", "nbf", "resource_access"}:
        raise ValueError("Reserved OIDC role claim")
    callbacks = browser_urls("KC_REDIRECT_URIS", "KC_REDIRECT_URI", public_redirect=public)
    origins = browser_urls("KC_WEB_ORIGINS", "KC_WEB_ORIGIN", origin=True, allow_empty=reader)
    for requested, variable, origin in (
        (callbacks, "KC_APPROVED_REDIRECT_URIS", False),
        (origins, "KC_APPROVED_WEB_ORIGINS", True),
    ):
        if variable not in os.environ:
            raise ValueError("Missing approved OIDC browser URLs")
        approved = browser_urls(
            variable,
            variable,
            origin=origin,
            public_redirect=public and not origin,
            allow_empty=reader and origin,
        )
        if reader and (
            requested != approved or requested != ([] if origin else ["http://127.0.0.1/callback"])
        ):
            raise ValueError("Capture reader requires only the exact approved loopback callback")
        if not set(requested) <= set(approved):
            raise ValueError("Unapproved OIDC browser URL")
    approved_gateway_roles = json.loads(os.environ["KC_APPROVED_GATEWAY_ROLE_SCOPE"])
    if (
        not isinstance(approved_gateway_roles, list)
        or any(
            not isinstance(name, str) or not re.fullmatch(r"[a-z][A-Za-z0-9:._/-]{0,255}", name)
            for name in approved_gateway_roles
        )
        or len(set(approved_gateway_roles)) != len(approved_gateway_roles)
        or not set(gateway_roles) <= set(approved_gateway_roles)
    ):
        raise ValueError("Invalid or unapproved OIDC gateway-role scope")
    logout_uris = origins
    if reader and approved_gateway_roles:
        raise ValueError("Capture reader cannot approve gateway roles")
    if "KC_POST_LOGOUT_REDIRECT_URIS" in os.environ:
        if "KC_APPROVED_POST_LOGOUT_REDIRECT_URIS" not in os.environ:
            raise ValueError("Missing approved OIDC post-logout redirect URIs")
        logout_uris = browser_urls(
            "KC_POST_LOGOUT_REDIRECT_URIS", "KC_POST_LOGOUT_REDIRECT_URIS", allow_empty=reader
        )
    if "KC_APPROVED_POST_LOGOUT_REDIRECT_URIS" in os.environ:
        approved_logout_uris = browser_urls(
            "KC_APPROVED_POST_LOGOUT_REDIRECT_URIS",
            "KC_APPROVED_POST_LOGOUT_REDIRECT_URIS",
            allow_empty=reader,
        )
        if reader and (logout_uris or approved_logout_uris):
            raise ValueError("Capture reader cannot configure logout redirects")
        if not set(logout_uris) <= set(approved_logout_uris):
            raise ValueError("Unapproved OIDC post-logout redirect URI")
    rotation = os.environ.get("KC_REFRESH_TOKEN_ROTATION_ENABLED", "false")
    if rotation not in ("true", "false"):
        raise ValueError("Invalid refresh token rotation setting")

    realm_mapper = {
        "name": client_id + "-effective-realm-roles",
        "protocol": "openid-connect",
        "protocolMapper": "oidc-usermodel-realm-role-mapper",
        "consentRequired": False,
        "config": {
            "claim.name": claim,
            "jsonType.label": "String",
            "multivalued": "true",
            "access.token.claim": "true",
            "id.token.claim": "true",
            "userinfo.token.claim": "true",
            "introspection.token.claim": "false",
            "usermodel.realmRoleMapping.rolePrefix": "",
        },
    }
    desired_mappers: list[dict[str, Any]] = [realm_mapper]
    if reader:
        # The ID token already carries sub. Add only the account name used by the JWT role.
        desired_mappers = [
            {
                "name": "capture-reader-username",
                "protocol": "openid-connect",
                "protocolMapper": "oidc-usermodel-property-mapper",
                "consentRequired": False,
                "config": {
                    "user.attribute": "username",
                    "claim.name": "preferred_username",
                    "jsonType.label": "String",
                    "id.token.claim": "true",
                    "access.token.claim": "false",
                    "userinfo.token.claim": "false",
                    "introspection.token.claim": "false",
                },
            }
        ]
    for audience in audiences:
        desired_mappers.append(
            {
                "name": "audience-" + audience,
                "protocol": "openid-connect",
                "protocolMapper": "oidc-audience-mapper",
                "config": {
                    "included.client.audience": audience,
                    "id.token.claim": "false",
                    "access.token.claim": "true",
                    "introspection.token.claim": "false",
                    "userinfo.token.claim": "false",
                },
            }
        )
    gateway_mapper_name = client_id + "-effective-gateway-roles"
    if gateway_roles:
        desired_mappers.append(
            {
                "name": gateway_mapper_name,
                "protocol": "openid-connect",
                "protocolMapper": "oidc-usermodel-client-role-mapper",
                "consentRequired": False,
                "config": {
                    "claim.name": "resource_access.agentgateway.roles",
                    "usermodel.clientRoleMapping.clientId": "agentgateway",
                    "usermodel.clientRoleMapping.rolePrefix": "",
                    "jsonType.label": "String",
                    "multivalued": "true",
                    "access.token.claim": "true",
                    "id.token.claim": "false",
                    "userinfo.token.claim": "false",
                    "introspection.token.claim": "false",
                },
            }
        )
    desired_names = {mapper["name"] for mapper in desired_mappers}
    if len(desired_names) != len(desired_mappers):
        raise ValueError("Conflicting OIDC mapper names")

    token = get_admin_token(base, os.environ["KC_ADMIN_USER"], os.environ["KC_ADMIN_PASSWORD"])
    realm_url = f"{base}/admin/realms/{quote(realm, safe='')}"
    url = realm_url

    def api(path="", method="GET", body=None, root=None):
        status, data = request(
            (root or url) + path,
            method=method,
            body=body,
            headers={"Authorization": f"Bearer {token}"},
        )
        if status not in (200, 201, 204) or (method == "GET" and status != 200):
            raise RuntimeError("Keycloak request failed")
        return data

    def lookup_client():
        clients = api("/clients?clientId=" + quote(client_id, safe=""), root=realm_url)
        if not isinstance(clients, list) or len(clients) > 1:
            raise RuntimeError("Ambiguous OIDC client lookup")
        if clients and (
            not isinstance(clients[0], dict)
            or clients[0].get("clientId") != client_id
            or not isinstance(clients[0].get("id"), str)
            or not clients[0]["id"].strip()
        ):
            raise RuntimeError("OIDC client lookup mismatch")
        return clients[0]["id"] if clients else None

    uuid = lookup_client()
    if uuid:
        url = f"{realm_url}/clients/{quote(uuid, safe='')}"
    expected = {
        "clientId": client_id,
        "enabled": False,
        "protocol": "openid-connect",
        "publicClient": public,
        "bearerOnly": False,
        "clientAuthenticatorType": "none" if public else "client-secret",
        "standardFlowEnabled": True,
        "directAccessGrantsEnabled": False,
        "serviceAccountsEnabled": False,
        "implicitFlowEnabled": False,
        "fullScopeAllowed": False,
        "redirectUris": callbacks,
        "webOrigins": origins,
    }
    attributes = {
        # An absent/empty attribute inherits login callbacks; "-" disables logout redirects.
        "post.logout.redirect.uris": "-" if reader else "##".join(logout_uris),
        "oauth2.device.authorization.grant.enabled": "false",
        "oidc.ciba.grant.enabled": "false",
        "client.use.refresh.tokens": "false" if reader else "true",
        "client.refresh.token.rotation.enabled": rotation,
    }
    if public:
        attributes["pkce.code.challenge.method"] = "S256"
    credentials = {} if public else {"secret": secret}
    # Keycloak derives origins from redirects on a partial PUT if existing origins are empty.
    toggle_fields = {"webOrigins": []} if reader else {}

    def disable():
        # A confirmed unsafe client must stop issuing tokens before correction.
        api(method="PUT", body={"enabled": False, **toggle_fields})
        if api().get("enabled") is not False:
            raise RuntimeError("Client disable readback mismatch")

    # This is already proven broader than the approved contract, so do not
    # leave it issuing unrestricted tokens if a later prerequisite read fails.
    if uuid and api().get("fullScopeAllowed") is True:
        disable()

    # Resolve prerequisites before any client mutation. An API outage here does
    # not disable a scoped client or create a partial new client. The exception
    # above is a confirmed unrestricted client, not a speculative outage guard.
    required_scopes = () if reader else ("basic", "profile", "email")
    scopes = api("/client-scopes", root=realm_url) if required_scopes else []
    identity_scopes = {}
    for name in required_scopes:
        matches = [scope for scope in scopes if scope.get("name") == name]
        if (
            len(matches) != 1
            or not isinstance(matches[0].get("id"), str)
            or not matches[0]["id"]
            or matches[0].get("protocol") != "openid-connect"
        ):
            raise RuntimeError("Required OIDC client scope lookup mismatch")
        identity_scopes[matches[0]["id"]] = name
    desired_scopes = set(identity_scopes)
    if len(desired_scopes) != len(required_scopes):
        raise RuntimeError("Ambiguous OIDC client scope IDs")
    roles = [api("/roles/" + quote(name, safe=""), root=realm_url) for name in role_names]
    for role, name in zip(roles, role_names):
        if (
            not isinstance(role, dict)
            or not isinstance(role.get("id"), str)
            or not role["id"].strip()
            or role.get("name") != name
            or role.get("clientRole") is not False
        ):
            raise RuntimeError("OIDC realm role lookup mismatch")
    expected_roles = {(role["id"], role["name"]) for role in roles}
    gateway_uuid, gateway_scope = None, []
    if gateway_roles:
        gateways = api("/clients?clientId=agentgateway", root=realm_url)
        if (
            not isinstance(gateways, list)
            or len(gateways) != 1
            or not isinstance(gateways[0], dict)
            or gateways[0].get("clientId") != "agentgateway"
            or not isinstance(gateways[0].get("id"), str)
            or not gateways[0]["id"].strip()
        ):
            raise RuntimeError("Gateway client lookup mismatch")
        gateway_uuid = gateways[0]["id"]
        for name in gateway_roles:
            role = api(
                f"/clients/{quote(gateway_uuid, safe='')}/roles/{quote(name, safe='')}",
                root=realm_url,
            )
            if (
                not isinstance(role, dict)
                or not isinstance(role.get("id"), str)
                or not role["id"].strip()
                or role.get("name") != name
                or role.get("clientRole") is not True
                or role.get("containerId") != gateway_uuid
            ):
                raise RuntimeError("Gateway role lookup mismatch")
            gateway_scope.append(role)
    expected_gateway = {(role["id"], role["name"]) for role in gateway_scope}
    allowed_ids = {role["id"] for role in roles + gateway_scope}

    def mapped_ids(mappings):
        return {r["id"] for r in mappings.get("realmMappings", [])} | {
            r["id"]
            for m in mappings.get("clientMappings", {}).values()
            for r in m.get("mappings", [])
        }

    unsafe_roles = set()

    def check_composites(role, visited):
        if role["id"] in visited:
            return
        visited.add(role["id"])
        if role.get("composite"):
            children = api(
                "/roles-by-id/" + quote(role["id"], safe="") + "/composites", root=realm_url
            )
            try:
                if any(child.get("id") not in allowed_ids for child in children):
                    raise ScopeDriftError("Composite role broadens OIDC scope")
                for child in children:
                    check_composites(child, visited)
            except ScopeDriftError:
                unsafe_roles.add(role["id"])
                raise

    for role in roles + gateway_scope:
        unsafe_roles.clear()
        try:
            check_composites(role, set())
        except ScopeDriftError:
            if uuid:
                assigned = mapped_ids(api("/scope-mappings"))
                for kind in ("default-client-scopes", "optional-client-scopes"):
                    for scope in api("/" + kind):
                        assigned |= mapped_ids(
                            api(
                                "/scope-mappings",
                                root=realm_url + "/client-scopes/" + quote(scope["id"], safe=""),
                            )
                        )
                if unsafe_roles & assigned or api().get("fullScopeAllowed") is True:
                    disable()
            raise

    def check_shared_scope(scope_id):
        root = realm_url + "/client-scopes/" + quote(scope_id, safe="")
        definition = api(root=root)
        if (
            not isinstance(definition, dict)
            or definition.get("id") != scope_id
            or definition.get("name") != identity_scopes[scope_id]
            or definition.get("protocol") != "openid-connect"
        ):
            raise ScopeDriftError("Identity client scope readback mismatch")
        mappings = api("/scope-mappings", root=root)
        effective = api("/scope-mappings/realm/composite", root=root)
        if not {(r["id"], r["name"]) for r in effective} <= expected_roles or any(
            item.get("mappings") for item in mappings.get("clientMappings", {}).values()
        ):
            raise ScopeDriftError("Attached client scope broadens OIDC role access")
        mappers = api("/protocol-mappers/models", root=root)
        if identity_scopes[scope_id] == "basic":
            subjects = [m for m in mappers if m.get("protocolMapper") == "oidc-sub-mapper"]
            if (
                len(subjects) != 1
                or subjects[0].get("protocol") != "openid-connect"
                or subjects[0].get("config", {}).get("access.token.claim") != "true"
            ):
                raise ScopeDriftError("Basic client scope must preserve the access token subject")
        if any(
            m.get("config", {}).get("claim.name", "").split(".")[0]
            in {
                claim.split(".")[0],
                "sub",
                "iss",
                "exp",
                "iat",
                "nbf",
                "aud",
                "azp",
                "resource_access",
                "realm_access",
            }
            or m.get("protocolMapper")
            not in {
                "oidc-sub-mapper",
                "oidc-usersessionmodel-note-mapper",
                "oidc-usermodel-property-mapper",
                "oidc-usermodel-attribute-mapper",
                "oidc-full-name-mapper",
            }
            for m in mappers
        ):
            raise ScopeDriftError("Attached client scope conflicts with OIDC permission mappers")

    for scope_id in desired_scopes:
        try:
            check_shared_scope(scope_id)
        except ScopeDriftError:
            if uuid and any(
                scope_id == scope["id"]
                for kind in ("default-client-scopes", "optional-client-scopes")
                for scope in api("/" + kind)
            ):
                disable()
            raise

    def check_client(enabled):
        configured = api()
        for key, value in {**expected, "enabled": enabled}.items():
            actual = configured.get(key)
            if isinstance(value, list):
                # Keycloak stores URL lists as sets; order is not part of the grant.
                if (
                    not isinstance(actual, list)
                    or len(actual) != len(value)
                    or set(actual) != set(value)
                ):
                    raise ScopeDriftError(f"Client readback mismatch: {key}")
            elif actual != value:
                raise ScopeDriftError(f"Client readback mismatch: {key}")
        for key, value in attributes.items():
            if configured.get("attributes", {}).get(key) != value:
                raise ScopeDriftError(f"Client attribute readback mismatch: {key}")
        if not public and get_client_secret(base, token, realm, uuid) != secret:
            raise ScopeDriftError("Client secret readback mismatch")

    def mapper_matches(actual, desired):
        actual = {**actual, "config": dict(actual.get("config", {}))}
        for prefix in (
            "usermodel.realmRoleMapping.rolePrefix",
            "usermodel.clientRoleMapping.rolePrefix",
        ):
            if prefix in desired["config"]:
                actual["config"].setdefault(prefix, "")
        return all(actual.get(key) == value for key, value in desired.items())

    def check_state(enabled):
        check_client(enabled)
        mappers = checked_resources(api("/protocol-mappers/models"), "role mapper")
        for desired in desired_mappers:
            matches = [m for m in mappers if m.get("name") == desired["name"]]
            if len(matches) != 1 or not mapper_matches(matches[0], desired):
                label = (
                    "Role"
                    if desired is realm_mapper
                    else "Gateway role"
                    if desired["name"] == gateway_mapper_name
                    else "Audience"
                )
                raise ScopeDriftError(label + " mapper readback mismatch")
        if len(mappers) != len(desired_names) or {m.get("name") for m in mappers} != desired_names:
            raise ScopeDriftError("Protocol mapper allowlist readback mismatch")
        mappings = checked_mappings(api("/scope-mappings"))
        actual = mappings.get("realmMappings", [])
        actual_gateway = [
            (m["id"], r["id"], r["name"])
            for m in mappings.get("clientMappings", {}).values()
            for r in m.get("mappings", [])
        ]
        if (
            len(actual) != len(roles)
            or {(r["id"], r["name"]) for r in actual} != expected_roles
            or len(actual_gateway) != len(gateway_scope)
            or set(actual_gateway) != {(gateway_uuid, r["id"], r["name"]) for r in gateway_scope}
        ):
            raise ScopeDriftError("Client role scope readback mismatch")
        effective = api("/scope-mappings/realm/composite")
        if {(r["id"], r["name"]) for r in effective} != expected_roles:
            raise ScopeDriftError("Effective role scope readback mismatch")
        if gateway_uuid:
            effective = api(
                "/scope-mappings/clients/" + quote(gateway_uuid, safe="") + "/composite"
            )
            if {(r["id"], r["name"]) for r in effective} != expected_gateway:
                raise ScopeDriftError("Effective gateway role scope readback mismatch")
        for kind in ("default-client-scopes", "optional-client-scopes"):
            attached = checked_resources(api("/" + kind), "attached scope", named=False)
            desired_ids = desired_scopes if kind == "default-client-scopes" else set()
            if len(attached) != len(desired_ids) or {s["id"] for s in attached} != desired_ids:
                raise ScopeDriftError("Client scope attachment readback mismatch")
            for scope in attached:
                # Attachment responses are brief representations; identity is
                # verified using the canonical scope record, including protocol.
                check_shared_scope(scope["id"])

    if uuid:
        try:
            check_state(True)
        except ScopeDriftError:
            disable()
        else:
            return  # A fully verified no-op never interrupts login or refresh.
    else:
        api(
            "/clients",
            "POST",
            {**expected, "attributes": attributes, **credentials},
            root=realm_url,
        )
        uuid = lookup_client()
        if not uuid:
            raise RuntimeError("OIDC client lookup mismatch")
        url = f"{realm_url}/clients/{quote(uuid, safe='')}"
    # Never use the generic upsert helper: it temporarily enables full scope.
    api(method="PUT", body={**expected, "attributes": attributes, **credentials})
    for kind in ("default-client-scopes", "optional-client-scopes"):
        desired_ids = desired_scopes if kind == "default-client-scopes" else set()
        attached = checked_resources(api("/" + kind), "attached scope", named=False)
        current = {scope["id"] for scope in attached}
        for scope_id in sorted(current - desired_ids):
            api(f"/{kind}/{quote(scope_id, safe='')}", "DELETE")
        for scope_id in sorted(desired_ids - current):
            api(f"/{kind}/{quote(scope_id, safe='')}", "PUT")
    mappings = checked_mappings(api("/scope-mappings"))
    current = mappings.get("realmMappings", [])
    stale = [r for r in current if (r["id"], r["name"]) not in expected_roles]
    if stale:
        api("/scope-mappings/realm", "DELETE", stale)
    missing = [r for r in roles if r["id"] not in {item["id"] for item in current}]
    if missing:
        api("/scope-mappings/realm", "POST", missing)
    for mapping in mappings.get("clientMappings", {}).values():
        stale = [
            r
            for r in mapping.get("mappings", [])
            if mapping["id"] != gateway_uuid or (r["id"], r["name"]) not in expected_gateway
        ]
        if stale:
            api("/scope-mappings/clients/" + quote(mapping["id"], safe=""), "DELETE", stale)
    if gateway_uuid:
        current_ids = {
            r["id"]
            for m in mappings.get("clientMappings", {}).values()
            if m["id"] == gateway_uuid
            for r in m.get("mappings", [])
        }
        missing = [r for r in gateway_scope if r["id"] not in current_ids]
        if missing:
            api("/scope-mappings/clients/" + quote(gateway_uuid, safe=""), "POST", missing)
    mappers = checked_resources(api("/protocol-mappers/models"), "role mapper")
    for item in mappers:
        if item.get("name") not in desired_names:
            if (
                item.get("protocolMapper") == "oidc-audience-mapper"
                or item.get("name") == gateway_mapper_name
                or (reader and item.get("name") == realm_mapper["name"])
            ):
                api("/protocol-mappers/models/" + quote(item["id"], safe=""), "DELETE")
            else:
                raise ScopeDriftError("Unexpected role claim mapper")
    for desired in desired_mappers:
        matches = [m for m in mappers if m.get("name") == desired["name"]]
        if not matches:
            api("/protocol-mappers/models", "POST", desired)
        elif not mapper_matches(matches[0], desired):
            api(
                "/protocol-mappers/models/" + quote(matches[0]["id"], safe=""),
                "PUT",
                {**desired, "id": matches[0]["id"]},
            )
    check_state(False)
    try:
        api(method="PUT", body={"enabled": True, **toggle_fields})
        check_client(True)
    except (Exception, SystemExit):
        disable()
        raise


def main() -> None:
    """Keep credential-bearing helper diagnostics out of Job logs."""
    try:
        with (
            open(os.devnull, "w") as sink,
            contextlib.redirect_stdout(sink),
            contextlib.redirect_stderr(sink),
        ):
            reconcile()
    except (Exception, SystemExit):
        print("Scoped OIDC reconciliation or readback failed", file=sys.stderr)
        sys.exit(1)
    print("Scoped OIDC client and effective-role mapper verified")


if __name__ == "__main__":
    main()
