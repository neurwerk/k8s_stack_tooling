"""Checked Keycloak reads and writes common to both scoped client commands."""

from __future__ import annotations

import contextlib
import os
import sys
from collections.abc import Callable, Mapping
from dataclasses import dataclass, field
from typing import NotRequired, TypedDict, cast
from urllib.parse import quote

from k8s_stack_tooling.api.http import debug_identifiers, request
from k8s_stack_tooling.keycloak.admin import get_admin_token, get_client_secret
from k8s_stack_tooling.keycloak.identity import Identified, Resource

SCOPE_KINDS = ("default-client-scopes", "optional-client-scopes")
MAPPERS = "/protocol-mappers/models"


class ScopeDriftError(RuntimeError):
    """A successful read established a configuration mismatch, not an API outage."""


class Mapper(TypedDict):
    name: str
    protocol: str
    protocolMapper: str
    consentRequired: NotRequired[bool]
    config: dict[str, str]


def audience_mapper(name: str, audience: str) -> Mapper:
    return {
        "name": name,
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


def record(data: object, kind: str) -> dict[str, object]:
    if not isinstance(data, dict):
        raise RuntimeError(f"Invalid {kind} lookup")
    # JSON object keys are strings; the values still need checking.
    return cast(dict[str, object], data)


def records(data: object, kind: str) -> list[dict[str, object]]:
    if not isinstance(data, list):
        raise RuntimeError(f"Invalid {kind} lookup")
    return [record(item, kind) for item in data]


def identified(data: object, kind: str) -> list[Identified]:
    items = records(data, kind)
    ids = set()
    for item in items:
        key = item.get("id")
        if not isinstance(key, str) or not key.strip() or key in ids:
            raise RuntimeError(f"Invalid or ambiguous {kind} ID")
        ids.add(key)
    # Brief representations need only the unique string ID checked above.
    return cast(list[Identified], items)


def checked_resources(data: object, kind: str) -> list[Resource]:
    """Validate all identities before using a list to add or remove grants."""
    items = identified(data, kind)
    names = set()
    for item in items:
        name = item.get("name")
        if not isinstance(name, str) or not name.strip() or name in names:
            raise RuntimeError(f"Invalid or ambiguous {kind} name")
        names.add(name)
    # Keep extra fields when handing the validated representations back to Keycloak.
    return cast(list[Resource], items)


def pairs(items: list[Resource]) -> set[tuple[str, str]]:
    return {(item["id"], item["name"]) for item in items}


@dataclass(frozen=True)
class RoleMappings:
    realm: list[Resource]
    clients: dict[str, list[Resource]]

    @property
    def ids(self) -> set[str]:
        return {r["id"] for r in self.realm} | {
            r["id"] for roles in self.clients.values() for r in roles
        }

    @property
    def client_roles(self) -> set[tuple[str, str, str]]:
        return {
            (client, r["id"], r["name"]) for client, roles in self.clients.items() for r in roles
        }


def checked_mappings(data: object) -> RoleMappings:
    mappings = record(data, "role mapping")
    realm = checked_resources(mappings.get("realmMappings", []), "realm role")
    clients = record(mappings.get("clientMappings", {}), "client mapping")
    entries = identified(list(clients.values()), "mapped client")
    return RoleMappings(
        realm,
        {entry["id"]: checked_resources(entry.get("mappings"), "client role") for entry in entries},
    )


@dataclass(frozen=True)
class Realm:
    base: str
    name: str
    token: str = field(repr=False)

    @classmethod
    def login(cls) -> Realm:
        base, name = os.environ["KC_INTERNAL_URL"], os.environ["KC_REALM"]
        token = get_admin_token(base, os.environ["KC_ADMIN_USER"], os.environ["KC_ADMIN_PASSWORD"])
        return cls(base, name, token)

    def call(self, path: str, method: str = "GET", body: object = None) -> object:
        status, data = request(
            f"{self.base}/admin/realms/{quote(self.name, safe='')}{path}",
            method=method,
            body=body,
            headers={"Authorization": f"Bearer {self.token}"},
        )
        if status not in (200, 201, 204) or (method == "GET" and status != 200):
            raise RuntimeError("Keycloak request failed")
        return data

    def lookup(self, client_id: str) -> str | None:
        clients = self.call("/clients?clientId=" + quote(client_id, safe=""))
        if not isinstance(clients, list) or len(clients) > 1:
            raise RuntimeError("Ambiguous scoped client lookup")
        if not clients:
            return None
        client = record(clients[0], "scoped client")
        uuid = client.get("id")
        if client.get("clientId") != client_id or not isinstance(uuid, str) or not uuid.strip():
            raise RuntimeError("Scoped client lookup mismatch")
        return uuid

    def role(self, name: str, client: str | None = None) -> Resource:
        prefix = "" if client is None else "/clients/" + quote(client, safe="")
        role = record(self.call(prefix + "/roles/" + quote(name, safe="")), "scoped role")
        key = role.get("id")
        client_role = client is not None
        if (
            not isinstance(key, str)
            or not key.strip()
            or role.get("name") != name
            or role.get("clientRole") is not client_role
            or (client_role and role.get("containerId") != client)
        ):
            raise RuntimeError("Scoped role lookup mismatch")
        # Both Resource fields and the expected owner were verified above.
        return cast(Resource, role)


@dataclass(frozen=True)
class Client:
    realm: Realm
    uuid: str
    reader: bool = False

    @property
    def path(self) -> str:
        return "/clients/" + quote(self.uuid, safe="")

    def read(self) -> dict[str, object]:
        return record(self.realm.call(self.path), "scoped client")

    def secret(self) -> str:
        return get_client_secret(self.realm.base, self.realm.token, self.realm.name, self.uuid)

    def toggle(self, enabled: bool) -> None:
        # Keycloak may derive origins from redirects on a partial PUT with empty origins.
        extra = {"webOrigins": []} if self.reader else {}
        self.realm.call(self.path, "PUT", {"enabled": enabled, **extra})

    def disable(self) -> None:
        self.toggle(False)
        if self.read().get("enabled") is not False:
            raise RuntimeError("Client disable readback mismatch")

    def attachments(self, kind: str) -> set[str]:
        scopes = identified(self.realm.call(f"{self.path}/{kind}"), "attached scope")
        return {scope["id"] for scope in scopes}

    def apply_attachments(self, defaults: set[str]) -> None:
        for kind in SCOPE_KINDS:
            wanted = defaults if kind == "default-client-scopes" else set()
            current = self.attachments(kind)
            for scope_id in sorted(current - wanted):
                self.realm.call(f"{self.path}/{kind}/{quote(scope_id, safe='')}", "DELETE")
            for scope_id in sorted(wanted - current):
                self.realm.call(f"{self.path}/{kind}/{quote(scope_id, safe='')}", "PUT")

    def mappers(self) -> dict[str, Resource]:
        items = checked_resources(self.realm.call(self.path + MAPPERS), "role mapper")
        return {item["name"]: item for item in items}


def mapper_matches(actual: Resource, desired: Mapper) -> bool:
    config = record(actual.get("config", {}), "mapper config").copy()
    for prefix in (
        "usermodel.realmRoleMapping.rolePrefix",
        "usermodel.clientRoleMapping.rolePrefix",
    ):
        if prefix in desired["config"]:
            config.setdefault(prefix, "")
    normalized = {**actual, "config": config}
    return all(normalized.get(key) == value for key, value in desired.items())


def mismatch(actual: Mapping[str, object], expected: Mapping[str, object]) -> str | None:
    for key, value in expected.items():
        found = actual.get(key)
        if isinstance(value, list):
            # Keycloak stores URL lists as sets; order is not part of the grant.
            if not isinstance(found, list) or len(found) != len(value) or set(found) != set(value):
                return key
        elif isinstance(value, bool):
            if found is not value:
                return key
        elif found != value:
            return key
    return None


def check_mappings(realm: Realm, path: str, expected: RoleMappings) -> None:
    actual = checked_mappings(realm.call(path))
    if pairs(actual.realm) != pairs(expected.realm) or actual.client_roles != expected.client_roles:
        raise ScopeDriftError("Client role scope readback mismatch")
    effective = checked_resources(realm.call(path + "/realm/composite"), "effective realm role")
    if pairs(effective) != pairs(expected.realm):
        raise ScopeDriftError("Effective role scope readback mismatch")
    for client, roles in expected.clients.items():
        effective = checked_resources(
            realm.call(f"{path}/clients/{quote(client, safe='')}/composite"),
            "effective gateway role",
        )
        if pairs(effective) != pairs(roles):
            raise ScopeDriftError("Effective gateway role scope readback mismatch")


def _remove_stale(realm: Realm, path: str, current: list[Resource], wanted: list[Resource]) -> None:
    keep = pairs(wanted)
    stale = [item for item in current if (item["id"], item["name"]) not in keep]
    if stale:
        realm.call(path, "DELETE", stale)


def _add_missing(
    realm: Realm, path: str, wanted: list[Resource], current: list[Resource] | None = None
) -> None:
    if current is None:
        present = pairs(checked_resources(realm.call(path), "role mapping"))
        missing = [item for item in wanted if (item["id"], item["name"]) not in present]
    else:
        ids = {item["id"] for item in current}
        missing = [item for item in wanted if item["id"] not in ids]
    if missing:
        realm.call(path, "POST", missing)


def apply_mappings(realm: Realm, path: str, expected: RoleMappings, *, reread: bool) -> None:
    current = checked_mappings(realm.call(path))
    _remove_stale(realm, path + "/realm", current.realm, expected.realm)
    if not reread:
        _add_missing(realm, path + "/realm", expected.realm, current.realm)
    for client, roles in current.clients.items():
        target = path + "/clients/" + quote(client, safe="")
        _remove_stale(realm, target, roles, expected.clients.get(client, []))
    # Service identities re-read the direct grants after all revocations, before adding any.
    if reread:
        _add_missing(realm, path + "/realm", expected.realm)
    for client, roles in expected.clients.items():
        target = path + "/clients/" + quote(client, safe="")
        _add_missing(realm, target, roles, None if reread else current.clients.get(client, []))


def run_command(reconcile: Callable[[], None], failure: str, success: str) -> None:
    """Suppress credential-bearing helper diagnostics, including during token acquisition."""
    try:
        with (
            open(os.devnull, "w") as sink,
            contextlib.redirect_stdout(sink),
            contextlib.redirect_stderr(sink),
        ):
            reconcile()
    except (Exception, SystemExit):
        print(failure, file=sys.stderr)
        debug_identifiers(client=os.environ.get("KC_CLIENT_ID"))
        sys.exit(1)
    print(success)
