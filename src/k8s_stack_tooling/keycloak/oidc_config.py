"""Parse the approved browser contract and derive its Keycloak representations."""

import json
import os
import re
from dataclasses import dataclass, field

from k8s_stack_tooling.keycloak.identity import (
    AUDIENCE,
    GATEWAY_ROLE,
    LOOPBACK_CALLBACK,
    REALM_ROLE,
    RESERVED_CLAIMS,
    RESERVED_CLIENT_IDS,
    scope_names,
    validate_browser_url,
)
from k8s_stack_tooling.keycloak.scoped import Mapper, audience_mapper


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


def _approved_urls(*, origin: bool, public: bool, reader: bool) -> list[str]:
    key = "WEB_ORIGIN" if origin else "REDIRECT_URI"
    variable = f"KC_APPROVED_{key}S"
    if variable not in os.environ:
        raise ValueError("Missing approved OIDC browser URLs")
    options = {
        "origin": origin,
        "public_redirect": public and not origin,
        "allow_empty": reader and origin,
    }
    requested = browser_urls(f"KC_{key}S", f"KC_{key}", **options)
    approved = browser_urls(variable, variable, **options)
    if reader and (requested != approved or requested != ([] if origin else [LOOPBACK_CALLBACK])):
        raise ValueError("Capture reader requires only the exact approved loopback callback")
    if not set(requested) <= set(approved):
        raise ValueError("Unapproved OIDC browser URL")
    return requested


def _logout_urls(origins: list[str], reader: bool) -> list[str]:
    requested = "KC_POST_LOGOUT_REDIRECT_URIS"
    approval = "KC_APPROVED_POST_LOGOUT_REDIRECT_URIS"
    if requested in os.environ and approval not in os.environ:
        raise ValueError("Missing approved OIDC post-logout redirect URIs")
    urls = (
        browser_urls(requested, requested, allow_empty=reader)
        if requested in os.environ
        else origins
    )
    if approval in os.environ:
        approved = browser_urls(approval, approval, allow_empty=reader)
        if reader and (urls or approved):
            raise ValueError("Capture reader cannot configure logout redirects")
        if not set(urls) <= set(approved):
            raise ValueError("Unapproved OIDC post-logout redirect URI")
    return urls


def _client_credentials() -> tuple[str, bool, str]:
    client_id = os.environ["KC_CLIENT_ID"]
    client_type = os.environ.get("KC_CLIENT_TYPE", "confidential")
    if client_type not in ("confidential", "public"):
        raise ValueError("Invalid OIDC client type")
    if client_type != os.environ.get("KC_APPROVED_CLIENT_TYPE", "confidential"):
        raise ValueError("Unapproved OIDC client type")
    public = client_type == "public"
    secret = os.environ.get("KC_CLIENT_SECRET", "")
    if public and secret:
        raise ValueError("Public OIDC clients must not supply a secret")
    if not public and not secret:
        raise ValueError("Missing client secret")
    if client_id in RESERVED_CLIENT_IDS:
        raise ValueError("Reserved platform OIDC client ID")
    if not re.fullmatch(AUDIENCE, client_id):
        raise ValueError("Invalid OIDC client ID")
    return client_id, public, secret


def _role_claim() -> str:
    claim = os.environ["KC_ROLE_CLAIM"]
    if not re.fullmatch(r"[a-z][a-z0-9_]*(?:\.[a-z][a-z0-9_]*)?", claim):
        raise ValueError("Invalid OIDC role claim")
    if claim.split(".")[0] in RESERVED_CLAIMS:
        raise ValueError("Reserved OIDC role claim")
    return claim


@dataclass(frozen=True)
class BrowserConfig:
    client_id: str
    public: bool
    secret: str = field(repr=False)
    realm_roles: list[str]
    audiences: list[str]
    gateway_roles: list[str]
    claim: str
    callbacks: list[str]
    origins: list[str]
    logout_uris: list[str]
    rotation: str

    @property
    def reader(self) -> bool:
        return self.client_id == "request-capture-reader"

    @property
    def realm_mapper(self) -> str:
        return self.client_id + "-effective-realm-roles"

    @property
    def gateway_mapper(self) -> str:
        return self.client_id + "-effective-gateway-roles"

    def client_fields(self) -> dict[str, object]:
        return {
            "clientId": self.client_id,
            "protocol": "openid-connect",
            "publicClient": self.public,
            "bearerOnly": False,
            "clientAuthenticatorType": "none" if self.public else "client-secret",
            "standardFlowEnabled": True,
            "directAccessGrantsEnabled": False,
            "serviceAccountsEnabled": False,
            "implicitFlowEnabled": False,
            "fullScopeAllowed": False,
            "redirectUris": self.callbacks,
            "webOrigins": self.origins,
        }

    def attributes(self) -> dict[str, str]:
        attrs = {
            # An absent/empty attribute inherits login callbacks; "-" disables logout redirects.
            "post.logout.redirect.uris": "-" if self.reader else "##".join(self.logout_uris),
            "oauth2.device.authorization.grant.enabled": "false",
            "oidc.ciba.grant.enabled": "false",
            "client.use.refresh.tokens": "false" if self.reader else "true",
            "client.refresh.token.rotation.enabled": self.rotation,
        }
        if self.public:
            attrs["pkce.code.challenge.method"] = "S256"
        return attrs


def browser_config() -> BrowserConfig:
    client_id, public, secret = _client_credentials()
    reader = client_id == "request-capture-reader"
    roles = scope_names(
        json.loads(os.environ["KC_REALM_ROLE_SCOPE"]), REALM_ROLE, "Invalid OIDC realm-role scope"
    )
    audiences = scope_names(
        json.loads(os.environ.get("KC_CLIENT_AUDIENCES", "[]")), AUDIENCE, "Invalid OIDC audiences"
    )
    gateway = scope_names(
        json.loads(os.environ.get("KC_GATEWAY_ROLE_SCOPE", "[]")),
        GATEWAY_ROLE,
        "Invalid OIDC gateway-role scope",
    )
    if reader and (not public or roles or audiences or gateway):
        raise ValueError("Capture reader requires a role-free public client without audiences")
    if not reader and not roles:
        raise ValueError("Invalid OIDC realm-role scope")
    if gateway and "agentgateway" not in audiences:
        raise ValueError("Gateway role scope requires the gateway audience")
    claim = _role_claim()
    callbacks = _approved_urls(origin=False, public=public, reader=reader)
    origins = _approved_urls(origin=True, public=public, reader=reader)
    approval_error = "Invalid or unapproved OIDC gateway-role scope"
    approved = scope_names(
        json.loads(os.environ["KC_APPROVED_GATEWAY_ROLE_SCOPE"]), GATEWAY_ROLE, approval_error
    )
    if not set(gateway) <= set(approved):
        raise ValueError(approval_error)
    if reader and approved:
        raise ValueError("Capture reader cannot approve gateway roles")
    logout_uris = _logout_urls(origins, reader)
    rotation = os.environ.get("KC_REFRESH_TOKEN_ROTATION_ENABLED", "false")
    if rotation not in ("true", "false"):
        raise ValueError("Invalid refresh token rotation setting")
    return BrowserConfig(
        client_id=client_id,
        public=public,
        secret=secret,
        realm_roles=roles,
        audiences=audiences,
        gateway_roles=gateway,
        claim=claim,
        callbacks=callbacks,
        origins=origins,
        logout_uris=logout_uris,
        rotation=rotation,
    )


def browser_mappers(config: BrowserConfig) -> list[Mapper]:
    if config.reader:
        # The ID token already carries sub. Add only the account name used by the JWT role.
        return [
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
    mappers: list[Mapper] = [
        {
            "name": config.realm_mapper,
            "protocol": "openid-connect",
            "protocolMapper": "oidc-usermodel-realm-role-mapper",
            "consentRequired": False,
            "config": {
                "claim.name": config.claim,
                "jsonType.label": "String",
                "multivalued": "true",
                "access.token.claim": "true",
                "id.token.claim": "true",
                "userinfo.token.claim": "true",
                "introspection.token.claim": "false",
                "usermodel.realmRoleMapping.rolePrefix": "",
            },
        }
    ]
    mappers.extend(audience_mapper("audience-" + name, name) for name in config.audiences)
    if config.gateway_roles:
        mappers.append(
            {
                "name": config.gateway_mapper,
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
    if len({mapper["name"] for mapper in mappers}) != len(mappers):
        raise ValueError("Conflicting OIDC mapper names")
    return mappers
