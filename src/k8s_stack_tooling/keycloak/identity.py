"""Identity rules shared by add-on validation and the scoped Keycloak commands."""

import re
from typing import TypedDict
from urllib.parse import urlsplit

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
RESERVED_CLAIMS = frozenset({"sub", "aud", "azp", "iss", "exp", "iat", "nbf", "resource_access"})
REALM_ROLE = r"[a-z][a-z0-9:-]*"
AUDIENCE = r"[a-z][a-z0-9-]*"
GATEWAY_ROLE = r"[a-z][A-Za-z0-9:._/-]{0,255}"
PERMISSION = (
    r"(?:llm:invoke|model:[A-Za-z0-9][A-Za-z0-9._/-]{0,127}:invoke|"
    r"provider:[a-z0-9][a-z0-9-]{0,47}:global-use)"
)
LOOPBACK_CALLBACK = "http://127.0.0.1/callback"


class Identified(TypedDict):
    id: str


class Resource(Identified):
    """Fields checked before reusing a complete Keycloak representation."""

    name: str


def validate_browser_url(
    value: str, *, origin: bool = False, public_redirect: bool = False
) -> None:
    if public_redirect and value == LOOPBACK_CALLBACK:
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


def scope_names(value: object, pattern: str, error: str) -> list[str]:
    if not isinstance(value, list):
        raise ValueError(error)
    result: list[str] = []
    for item in value:
        if not isinstance(item, str) or not re.fullmatch(pattern, item):
            raise ValueError(error)
        result.append(item)
    if len(set(result)) != len(result):
        raise ValueError(error)
    return result


def service_permissions(value: object) -> list[str]:
    return scope_names(value, PERMISSION, "Invalid machine permission allowlist")


def includes_model_invocation(permissions: list[str]) -> bool:
    return "llm:invoke" in permissions and any(p.startswith("model:") for p in permissions)
