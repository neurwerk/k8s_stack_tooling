"""Browser and service identity requests and their approved effective settings."""

from __future__ import annotations

import re
from collections.abc import Mapping
from typing import Literal

from pydantic import Field, ValidationError, field_validator, model_validator

from k8s_stack_tooling.keycloak.identity import (
    AUDIENCE,
    GATEWAY_ROLE,
    REALM_ROLE,
    RESERVED_CLAIMS,
    RESERVED_CLIENT_IDS,
    includes_model_invocation,
    service_permissions,
    validate_browser_url,
)

from .contracts import Contract, ContractError, FieldRef, InstanceName, Name

_URL_FIELDS = {"redirectUris", "webOrigins", "postLogoutRedirectUris"}
_SERVICE_FIELDS = {"clientId", "realmRoles", "gatewayPermissions", "audiences"}


def _check_urls(key: str, values: list[str], client_type: str) -> None:
    for value in values:
        validate_browser_url(
            value,
            origin=key == "webOrigins",
            public_redirect=key == "redirectUris" and client_type == "public",
        )


class Authentication(Contract):
    client_id: Name = Field(alias="clientId")
    client_type: Literal["confidential", "public"] = Field(
        default="confidential", alias="clientType"
    )
    redirect_uris: list[str] = Field(alias="redirectUris", min_length=1, max_length=100)
    web_origins: list[str] = Field(alias="webOrigins", min_length=1, max_length=100)
    logout_uris: list[str] = Field(
        default_factory=list, alias="postLogoutRedirectUris", max_length=100
    )
    realm_roles: list[str] = Field(alias="realmRoles", min_length=1, max_length=100)
    role_claim: str = Field(alias="roleClaim", pattern=r"^[a-z][a-z0-9_]*(\.[a-z][a-z0-9_]*)?$")
    audiences: list[str] = Field(default_factory=list)
    refresh_token_rotation: bool = Field(default=True, alias="refreshTokenRotation")
    mode: Literal["login-only", "login+gateway"] = "login-only"
    user_token_forwarding: bool = Field(default=False, alias="userTokenForwarding")
    gateway_permissions: list[str] = Field(default_factory=list, alias="gatewayPermissions")

    @field_validator("client_id")
    @classmethod
    def addon_client(cls, value: str) -> str:
        if value in RESERVED_CLIENT_IDS:
            raise ValueError("reserved authentication client ID")
        return value

    @field_validator(
        "redirect_uris",
        "web_origins",
        "logout_uris",
        "realm_roles",
        "audiences",
        "gateway_permissions",
    )
    @classmethod
    def unique(cls, value: list[str]) -> list[str]:
        if len(value) != len(set(value)):
            raise ValueError("authentication lists must be unique")
        return value

    @model_validator(mode="after")
    def authentication_contract(self) -> Authentication:
        _check_urls("redirectUris", self.redirect_uris, self.client_type)
        _check_urls("webOrigins", self.web_origins, self.client_type)
        _check_urls("postLogoutRedirectUris", self.logout_uris, self.client_type)
        for values, pattern in (
            (self.realm_roles, REALM_ROLE),
            (self.audiences, AUDIENCE),
            (self.gateway_permissions, GATEWAY_ROLE),
        ):
            if any(not re.fullmatch(pattern, value) for value in values):
                raise ValueError("invalid authentication scope")
        if self.role_claim.split(".")[0] in RESERVED_CLAIMS:
            raise ValueError("reserved authentication claim")
        if self.mode == "login-only":
            if self.gateway_permissions or "agentgateway" in self.audiences:
                raise ValueError("login-only cannot request gateway access")
        elif not self.user_token_forwarding or "agentgateway" not in self.audiences:
            raise ValueError("gateway mode requires user-token forwarding and audience")
        return self


class BrowserSettings(Contract):
    namespace: Name
    settings: Name
    approval: Name


class ServiceSettings(Contract):
    namespace: Name
    settings: Name
    approval: Name


class IdentityRequest(Contract):
    id: Name
    mode: Literal["browser", "service"]
    client_id: InstanceName = Field(alias="clientId")
    client_type: Literal["confidential", "public"] = Field(
        default="confidential", alias="clientType"
    )
    secret: FieldRef | None = None
    browser: Authentication | None = None
    browser_settings: BrowserSettings | None = Field(default=None, alias="browserSettings")
    service_settings: ServiceSettings | None = Field(default=None, alias="serviceSettings")
    realm_roles: list[str] = Field(default_factory=list, alias="realmRoles", max_length=100)
    gateway_permissions: list[str] = Field(
        default_factory=list, alias="gatewayPermissions", max_length=100
    )
    audiences: list[Name] = Field(default_factory=list, max_length=100)
    when: Name | None = None

    @model_validator(mode="after")
    def scope(self) -> IdentityRequest:
        if self.client_id in RESERVED_CLIENT_IDS:
            raise ValueError("reserved identity client")
        if self.client_type == "public":
            if self.mode != "browser" or self.secret is not None:
                raise ValueError("public identities require secretless browser authentication")
        elif self.secret is None:
            raise ValueError("confidential identities require a secret")
        if self.mode == "browser":
            self._check_browser()
        else:
            self._check_service()
        return self

    def _check_browser(self) -> None:
        if (
            self.service_settings is not None
            or (self.browser is None) == (self.browser_settings is None)
            or (self.browser is not None and self.browser.client_id != self.client_id)
            or (self.browser is not None and self.browser.client_type != self.client_type)
            or self.realm_roles
            or self.gateway_permissions
            or self.audiences
        ):
            raise ValueError("browser identity requires one consistent browser scope")

    def _check_service(self) -> None:
        browser = self.browser is not None or self.browser_settings is not None
        if self.service_settings is not None:
            if browser or self.realm_roles or self.gateway_permissions or self.audiences:
                raise ValueError("service settings cannot be combined with literal identity scopes")
            return
        if browser or self.audiences != ["agentgateway"] or not self.gateway_permissions:
            raise ValueError("service identity requires explicit gateway scope")
        # Service permissions have a narrower grammar than browser gateway roles.
        service_permissions(self.realm_roles)
        service_permissions(self.gateway_permissions)
        if not includes_model_invocation(self.gateway_permissions):
            raise ValueError("service identity requires explicit model invocation scope")


def _approved_list(value: object, error: str) -> list[str]:
    if not isinstance(value, list) or len(value) > 100:
        raise ContractError(error)
    result: list[str] = []
    for item in value:
        if not isinstance(item, str):
            raise ContractError(error)
        result.append(item)
    if len(set(result)) != len(result):
        raise ContractError(error)
    return result


def resolve_service_identity(
    request: IdentityRequest, effective_values: Mapping[str, object]
) -> IdentityRequest:
    """Resolve generic service request/approval fields, never product-specific settings."""
    if request.mode != "service" or request.service_settings is None:
        raise ContractError("service settings reference is required")
    service = effective_values.get("service")
    approval = effective_values.get("serviceApproval")
    if (
        not isinstance(service, dict)
        or set(service) != _SERVICE_FIELDS
        or service.get("clientId") != request.client_id
        or not isinstance(approval, dict)
        or set(approval) != _SERVICE_FIELDS
        or approval.get("clientId") != request.client_id
    ):
        raise ContractError("effective service identity does not match client approval")
    try:
        values = request.model_dump(by_alias=True)
        values.update(service)
        values["serviceSettings"] = None
        resolved = IdentityRequest.model_validate(values)
    except (ValidationError, TypeError):
        raise ContractError("invalid effective service settings") from None
    error = "effective service scope differs from client approval"
    for key, requested in (
        ("realmRoles", resolved.realm_roles),
        ("gatewayPermissions", resolved.gateway_permissions),
        ("audiences", resolved.audiences),
    ):
        if set(requested) != set(_approved_list(approval.get(key), error)):
            raise ContractError(error)
    return resolved


def _check_browser_approval(browser: Authentication, approval: object) -> None:
    if (
        not isinstance(approval, dict)
        or browser.client_type != approval.get("clientType", "confidential")
        or approval.get("clientId") != browser.client_id
    ):
        raise ContractError("effective browser identity does not match client approval")
    error = "effective browser scope exceeds client approval"
    for key, requested in (
        ("redirectUris", browser.redirect_uris),
        ("webOrigins", browser.web_origins),
        ("postLogoutRedirectUris", browser.logout_uris),
        ("realmRoles", browser.realm_roles),
        ("audiences", browser.audiences),
        ("gatewayPermissions", browser.gateway_permissions),
    ):
        allowed = _approved_list(approval.get(key, []), error)
        if not set(requested) <= set(allowed):
            raise ContractError(error)
        if key in _URL_FIELDS:
            try:
                _check_urls(key, allowed, browser.client_type)
            except ValueError:
                raise ContractError("invalid approved browser URL") from None


def resolve_browser_identity(
    request: IdentityRequest, effective_values: Mapping[str, object]
) -> IdentityRequest:
    """Validate final merged Helm values against clientApproval, without URL templates."""
    if request.mode != "browser" or request.browser_settings is None:
        raise ContractError("browser settings reference is required")
    try:
        browser = Authentication.model_validate(effective_values.get("authentication"))
        if browser.client_id != request.client_id or browser.client_type != request.client_type:
            raise ContractError("effective browser identity does not match client approval")
        _check_browser_approval(browser, effective_values.get("clientApproval"))
        resolved = request.model_dump(by_alias=True)
        resolved["browserSettings"] = None
        resolved["browser"] = browser.model_dump(by_alias=True)
        return IdentityRequest.model_validate(resolved)
    except ValidationError:
        raise ContractError("invalid effective browser settings") from None
