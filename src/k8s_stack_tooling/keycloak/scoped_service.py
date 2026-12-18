"""Reconcile an explicitly approved, owned machine identity without rotating secrets."""

import json
import os
import re
from dataclasses import dataclass, field
from pathlib import Path
from urllib.parse import quote

from k8s_stack_tooling.keycloak.identity import (
    RESERVED_CLIENT_IDS,
    Resource,
    includes_model_invocation,
    service_permissions,
)
from k8s_stack_tooling.keycloak.scoped import (
    MAPPERS,
    SCOPE_KINDS,
    Client,
    Mapper,
    Realm,
    RoleMappings,
    ScopeDriftError,
    apply_mappings,
    audience_mapper,
    check_mappings,
    mapper_matches,
    mismatch,
    record,
    run_command,
)

OWNER_ATTRIBUTE = "neurwerk.scoped-service-client"


@dataclass(frozen=True)
class ServiceConfig:
    client_id: str
    realm_roles: list[str]
    gateway_roles: list[str]
    secret: str = field(repr=False)

    @property
    def owner(self) -> str:
        return "v1:" + self.client_id

    def attributes(self) -> dict[str, str]:
        return {
            OWNER_ATTRIBUTE: self.owner,
            "oauth2.device.authorization.grant.enabled": "false",
            "oidc.ciba.grant.enabled": "false",
            "client.use.refresh.tokens": "false",
            "client_credentials.use_refresh_token": "false",
            "standard.token.exchange.enabled": "false",
        }

    def client_fields(self) -> dict[str, object]:
        return {
            "clientId": self.client_id,
            "protocol": "openid-connect",
            "publicClient": False,
            "bearerOnly": False,
            "clientAuthenticatorType": "client-secret",
            "standardFlowEnabled": False,
            "implicitFlowEnabled": False,
            "directAccessGrantsEnabled": False,
            "serviceAccountsEnabled": True,
            "fullScopeAllowed": False,
            "authorizationServicesEnabled": False,
            "redirectUris": [],
            "webOrigins": [],
        }


def _secret() -> str:
    if ("KC_CLIENT_SECRET" in os.environ) == ("KC_CLIENT_SECRET_FILE" in os.environ):
        raise ValueError("Select exactly one machine secret source")
    secret = (
        os.environ["KC_CLIENT_SECRET"]
        if "KC_CLIENT_SECRET" in os.environ
        else Path(os.environ["KC_CLIENT_SECRET_FILE"]).read_text()
    )
    if not secret or secret != secret.strip():
        raise ValueError("Invalid machine client secret")
    return secret


def _service_config() -> ServiceConfig:
    client_id = os.environ["KC_CLIENT_ID"]
    if (
        not re.fullmatch(r"[a-z](?:[a-z0-9-]{0,126}[a-z0-9])?", client_id)
        or client_id in RESERVED_CLIENT_IDS
    ):
        raise ValueError("Invalid or reserved machine client ID")
    realm_roles = service_permissions(json.loads(os.environ.get("KC_REALM_ROLE_SCOPE", "[]")))
    gateway_roles = service_permissions(json.loads(os.environ["KC_GATEWAY_ROLE_SCOPE"]))
    audiences = json.loads(os.environ["KC_CLIENT_AUDIENCES"])
    approval = json.loads(os.environ["KC_CLIENT_APPROVAL"])
    if (
        audiences != ["agentgateway"]
        or not isinstance(approval, dict)
        or set(approval) != {"clientId", "realmRoles", "gatewayPermissions", "audiences"}
        or approval["clientId"] != client_id
        or approval["audiences"] != audiences
        or set(service_permissions(approval["realmRoles"])) != set(realm_roles)
        or set(service_permissions(approval["gatewayPermissions"])) != set(gateway_roles)
        or not includes_model_invocation(gateway_roles)
    ):
        raise ValueError("Machine client requires exact trusted approval")
    return ServiceConfig(client_id, realm_roles, gateway_roles, _secret())


def _mappers() -> list[Mapper]:
    mappers: list[Mapper] = [
        {
            "name": "machine-subject",
            "protocol": "openid-connect",
            "protocolMapper": "oidc-sub-mapper",
            "config": {"access.token.claim": "true", "introspection.token.claim": "false"},
        },
        audience_mapper("machine-audience", "agentgateway"),
    ]
    for kind, claim, mapper, extra in (
        ("realm", "realm_access.roles", "realm", {}),
        (
            "gateway",
            "resource_access.agentgateway.roles",
            "client",
            {"usermodel.clientRoleMapping.clientId": "agentgateway"},
        ),
    ):
        mappers.append(
            {
                "name": "machine-" + kind + "-roles",
                "protocol": "openid-connect",
                "protocolMapper": "oidc-usermodel-" + mapper + "-role-mapper",
                "config": {
                    "claim.name": claim,
                    "jsonType.label": "String",
                    "multivalued": "true",
                    "access.token.claim": "true",
                    "id.token.claim": "false",
                    "userinfo.token.claim": "false",
                    "introspection.token.claim": "false",
                    **extra,
                },
            }
        )
    return mappers


def _owned_client(realm: Realm, config: ServiceConfig) -> Client | None:
    uuid = realm.lookup(config.client_id)
    if not uuid:
        return None
    client = Client(realm, uuid)
    attributes = record(client.read().get("attributes", {}), "machine attributes")
    if attributes.get(OWNER_ATTRIBUTE) != config.owner:
        raise ValueError("Existing machine client is not owned by this helper")
    if client.secret() != config.secret:
        raise ValueError("Machine secret mismatch; rotation is a separate operation")
    return client


def _permissions(
    realm: Realm, client: Client | None, selected: list[str], gateway: str | None = None
) -> list[Resource]:
    roles = []
    for name in selected:
        role = realm.role(name, gateway)
        # Only a successful identity-checked read can prove unsafe scope drift.
        if role.get("composite") is True:
            if client:
                client.disable()
            raise ValueError("Machine permission must be an exact non-composite role")
        if role.get("composite") is not False:
            raise RuntimeError("Machine permission lookup incomplete")
        roles.append(role)
    return roles


def _account_path(client: Client, client_id: str) -> str:
    user = record(client.realm.call(client.path + "/service-account-user"), "machine account")
    key = user.get("id")
    if (
        not isinstance(key, str)
        or not key.strip()
        or user.get("username") != "service-account-" + client_id
    ):
        raise RuntimeError("Machine service account lookup mismatch")
    path = "/users/" + quote(key, safe="")
    groups = client.realm.call(path + "/groups")
    if not isinstance(groups, list):
        raise RuntimeError("Machine service account group lookup incomplete")
    if groups:
        client.disable()
        raise ValueError("Machine service account must not inherit group permissions")
    return path


def _check_state(client: Client, config: ServiceConfig, roles: RoleMappings, enabled: bool) -> None:
    actual = client.read()
    # Keycloak omits this nullable flag when authorization services are disabled.
    actual.setdefault("authorizationServicesEnabled", False)
    if mismatch(actual, {**config.client_fields(), "enabled": enabled}):
        raise ScopeDriftError("Machine client configuration differs")
    if mismatch(record(actual.get("attributes", {}), "machine attributes"), config.attributes()):
        raise ScopeDriftError("Machine client attributes differ")
    if client.secret() != config.secret:
        raise ScopeDriftError("Machine secret readback differs")
    if any(client.attachments(kind) for kind in SCOPE_KINDS):
        raise ScopeDriftError("Machine client has shared scopes")
    mappers = client.mappers()
    desired = _mappers()
    if len(mappers) != len(desired) or any(
        item["name"] not in mappers or not mapper_matches(mappers[item["name"]], item)
        for item in desired
    ):
        raise ScopeDriftError("Machine protocol mapper readback differs")
    check_mappings(client.realm, client.path + "/scope-mappings", roles)
    account = _account_path(client, config.client_id)
    check_mappings(client.realm, account + "/role-mappings", roles)


def _apply(
    realm: Realm, client: Client | None, config: ServiceConfig, roles: RoleMappings
) -> Client:
    body = {
        **config.client_fields(),
        "enabled": False,
        "attributes": config.attributes(),
        "defaultClientScopes": [],
        "optionalClientScopes": [],
    }
    if client is None:
        realm.call("/clients", "POST", {**body, "secret": config.secret})
        uuid = realm.lookup(config.client_id)
        if not uuid:
            raise RuntimeError("Created machine client lookup failed")
        client = Client(realm, uuid)
        attributes = record(client.read().get("attributes", {}), "machine attributes")
        if attributes.get(OWNER_ATTRIBUTE) != config.owner:
            raise RuntimeError("Created machine ownership readback failed")
    else:
        client.disable()
    # Never send a secret on update: an existing identity cannot be silently rotated.
    realm.call(client.path, "PUT", body)
    client.apply_attachments(set())
    account = _account_path(client, config.client_id)
    for path in (client.path + "/scope-mappings", account + "/role-mappings"):
        apply_mappings(realm, path, roles, reread=True)
    path = client.path + MAPPERS
    for mapper in client.mappers().values():
        realm.call(path + "/" + quote(mapper["id"], safe=""), "DELETE")
    for desired in _mappers():
        realm.call(path, "POST", desired)
    return client


def reconcile() -> None:
    config = _service_config()
    realm = Realm.login()
    client = _owned_client(realm, config)
    gateway = realm.lookup("agentgateway")
    if not gateway:
        raise RuntimeError("Missing gateway client")
    roles = RoleMappings(
        _permissions(realm, client, config.realm_roles),
        {gateway: _permissions(realm, client, config.gateway_roles, gateway)},
    )
    if client:
        try:
            _check_state(client, config, roles, True)
            return
        except ScopeDriftError:
            pass
    client = _apply(realm, client, config, roles)
    _check_state(client, config, roles, False)
    try:
        client.toggle(True)
        _check_state(client, config, roles, True)
    except (Exception, SystemExit):
        client.toggle(False)
        raise


def main() -> None:
    run_command(
        reconcile,
        "Scoped service client reconciliation or readback failed",
        "Scoped service client and exact permissions verified",
    )


if __name__ == "__main__":
    main()
