"""Reconcile Keycloak's managed Active Directory provider and group mappers."""

from __future__ import annotations

import logging
from collections.abc import Mapping
from dataclasses import dataclass
from typing import Any, Literal, NotRequired, TypedDict, cast
from urllib.parse import quote

import requests

from k8s_stack_tooling.api.http import debug_identifiers, http_error
from k8s_stack_tooling.keycloak.directory_config import (
    DIRECTORY_GROUP_MAPPER_NAME,
    DIRECTORY_GROUP_OWNER_SUBTYPE,
    DIRECTORY_GROUP_PATH,
    GROUP_TARGET_PATTERN,
    LDAP_ENTRY_DN_ATTRIBUTE,
    LDAP_MAPPER_PROVIDER_TYPE,
    MAPPING_NAME_PREFIX,
    MAPPING_OWNER_SUBTYPE,
    ActiveDirectoryConfig,
    DirectoryMapper,
    group_dns,
    mapper_representations,
    provider_config,
)
from k8s_stack_tooling.keycloak.identity import Resource

logger = logging.getLogger(__name__)

MANAGED_PROVIDER_NAME = "microsoft-active-directory"
USER_STORAGE_PROVIDER_TYPE = "org.keycloak.storage.UserStorageProvider"
MASKED_SECRET = "**********"
REQUEST_TIMEOUT_SECONDS = 30
CONFLICTING_FULL_NAME_MAPPER = "full name"
FULL_NAME_MAPPER_PROVIDER_ID = "full-name-ldap-mapper"
MAPPING_TRANSITION_SUBTYPE = "k8s-stack-tooling.group-reconciliation-pending.v1"
MANAGED_PROVIDER_SUBTYPE = "k8s-stack-tooling.active-directory.v1"


class ActiveDirectoryError(RuntimeError):
    pass


class _Component(TypedDict):
    id: str
    name: str
    parentId: str
    providerId: str
    providerType: str
    subType: NotRequired[str | None]
    config: NotRequired[dict[str, object]]


def _request_json(
    session: requests.Session,
    method: str,
    url: str,
    *,
    expected_statuses: set[int],
    json: Mapping[str, Any] | None = None,
    params: dict[str, str] | None = None,
) -> object:
    response = session.request(
        method,
        url,
        json=json,
        params=params,
        timeout=REQUEST_TIMEOUT_SECONDS,
    )
    if response.status_code not in expected_statuses:
        raise ActiveDirectoryError(f"Keycloak {method} failed ({http_error(response.status_code)})")
    if not response.content:
        return None
    try:
        return response.json()
    except ValueError:
        raise ActiveDirectoryError("Keycloak returned an invalid JSON response") from None


def _component_url(keycloak_url: str, realm_name: str) -> str:
    realm = quote(realm_name, safe="")
    return f"{keycloak_url.rstrip('/')}/admin/realms/{realm}/components"


def _get_components(
    session: requests.Session,
    components_url: str,
    *,
    name: str | None,
    parent: str,
    component_type: str,
) -> list[_Component]:
    payload = _request_json(
        session,
        "GET",
        components_url,
        expected_statuses={200},
        params={"parent": parent, "type": component_type, **({"name": name} if name else {})},
    )
    if not isinstance(payload, list):
        raise ActiveDirectoryError("Keycloak returned invalid component data")
    seen = set()
    for item in payload:
        if not isinstance(item, dict):
            raise ActiveDirectoryError("Keycloak returned invalid component data")
        if item.get("parentId") != parent or item.get("providerType") != component_type:
            raise ActiveDirectoryError("Keycloak returned components outside the requested scope")
        identity = (item.get("id"), item.get("name"), item.get("providerId"))
        if (
            not all(isinstance(value, str) and value.strip() for value in identity)
            or identity[0] in seen
        ):
            raise ActiveDirectoryError(
                "Keycloak returned incomplete or ambiguous component identities"
            )
        seen.add(identity[0])
        subtype = item.get("subType")
        if (subtype is not None and not isinstance(subtype, str)) or not isinstance(
            item.get("config", {}), dict
        ):
            raise ActiveDirectoryError("Keycloak returned invalid component settings")
    # Keep extra server fields for updates after checking identities, scope and optional fields.
    return cast(list[_Component], payload)


def _find_managed_component(components: list[_Component], name: str) -> _Component | None:
    matching = [component for component in components if component.get("name") == name]
    if len(matching) > 1:
        raise ActiveDirectoryError("multiple managed Keycloak components have the same name")
    return matching[0] if matching else None


def _component_needs_update(existing: Mapping[str, object], desired: Mapping[str, object]) -> bool:
    for key in ("name", "parentId", "providerId", "providerType", "subType"):
        if existing.get(key) != desired.get(key):
            return True

    existing_config = existing.get("config")
    desired_config = desired.get("config")
    if not isinstance(existing_config, dict) or not isinstance(desired_config, dict):
        return True
    for key, value in desired_config.items():
        if key == "bindCredential" and existing_config.get(key) == [MASKED_SECRET]:
            continue
        if existing_config.get(key, [] if value == [] else None) != value:
            return True
    return False


def _verify_component_readback(
    session: requests.Session,
    components_url: str,
    desired: Mapping[str, object],
    *,
    expected_id: str | None = None,
) -> _Component:
    name = desired.get("name")
    parent_id = desired.get("parentId")
    component_type = desired.get("providerType")
    if (
        not isinstance(name, str)
        or not name
        or not isinstance(parent_id, str)
        or not parent_id
        or not isinstance(component_type, str)
        or not component_type
    ):
        raise ActiveDirectoryError("desired Keycloak component identity is invalid")
    actual = _find_managed_component(
        _get_components(
            session,
            components_url,
            name=name,
            parent=parent_id,
            component_type=component_type,
        ),
        name,
    )
    if actual is None:
        raise ActiveDirectoryError("Keycloak component readback is missing")
    if expected_id is not None and actual["id"] != expected_id:
        raise ActiveDirectoryError("Keycloak component readback has an unexpected ID")
    if not isinstance(actual.get("config"), dict) or not isinstance(desired.get("config"), dict):
        raise ActiveDirectoryError("Keycloak component readback is incomplete")
    if _component_needs_update(actual, desired):
        raise ActiveDirectoryError("Keycloak component readback did not match desired state")
    return actual


def _create_component(
    session: requests.Session, components_url: str, representation: Mapping[str, object]
) -> _Component:
    _request_json(
        session,
        "POST",
        components_url,
        expected_statuses={201},
        json=representation,
    )
    return _verify_component_readback(session, components_url, representation)


def _update_component(
    session: requests.Session,
    components_url: str,
    component_id: str,
    representation: Mapping[str, object],
) -> _Component:
    _request_json(
        session,
        "PUT",
        f"{components_url}/{quote(component_id, safe='')}",
        expected_statuses={204},
        json={"id": component_id, **representation},
    )
    return _verify_component_readback(
        session,
        components_url,
        representation,
        expected_id=component_id,
    )


def _upsert_mapper(
    session: requests.Session,
    components_url: str,
    provider_id: str,
    desired: DirectoryMapper,
) -> str:
    name = desired["name"]
    existing = _find_managed_component(
        _get_components(
            session,
            components_url,
            name=name,
            parent=provider_id,
            component_type=LDAP_MAPPER_PROVIDER_TYPE,
        ),
        name,
    )
    if existing is None:
        existing = _create_component(session, components_url, desired)
    else:
        if existing.get("providerId") != desired["providerId"] or existing.get(
            "subType"
        ) != desired.get("subType"):
            raise ActiveDirectoryError("unmanaged mapper conflicts with a reserved name")
        if _component_needs_update(existing, desired):
            existing = _update_component(session, components_url, existing["id"], desired)
    return existing["id"]


def _remove_conflicting_full_name_mapper(
    session: requests.Session,
    components_url: str,
    provider_id: str,
) -> None:
    components = _get_components(
        session,
        components_url,
        name=CONFLICTING_FULL_NAME_MAPPER,
        parent=provider_id,
        component_type=LDAP_MAPPER_PROVIDER_TYPE,
    )
    conflicting = [
        component
        for component in components
        if component.get("name") == CONFLICTING_FULL_NAME_MAPPER
        and component.get("providerId") == FULL_NAME_MAPPER_PROVIDER_ID
    ]
    if len(conflicting) > 1:
        raise ActiveDirectoryError("multiple conflicting full name mappers exist")
    if not conflicting:
        return
    if conflicting[0].get("subType") is not None:
        raise ActiveDirectoryError("conflicting full name mapper has an unmanaged subtype")
    mapper_id = conflicting[0]["id"]
    _request_json(
        session,
        "DELETE",
        f"{components_url}/{quote(mapper_id, safe='')}",
        expected_statuses={204},
    )
    readback = _get_components(
        session,
        components_url,
        name=CONFLICTING_FULL_NAME_MAPPER,
        parent=provider_id,
        component_type=LDAP_MAPPER_PROVIDER_TYPE,
    )
    if any(
        component.get("name") == CONFLICTING_FULL_NAME_MAPPER
        and component.get("providerId") == FULL_NAME_MAPPER_PROVIDER_ID
        for component in readback
    ):
        raise ActiveDirectoryError("conflicting full name mapper deletion was not persisted")


def _preflight_connection(
    session: requests.Session,
    keycloak_url: str,
    realm_name: str,
    config: ActiveDirectoryConfig,
) -> None:
    endpoint = (
        f"{keycloak_url.rstrip('/')}/admin/realms/{quote(realm_name, safe='')}/testLDAPConnection"
    )
    connection = {
        "connectionUrl": config.connection_url,
        "bindDn": config.bind_dn,
        "bindCredential": config.bind_credential,
        "authType": "simple",
        "startTls": "false",
        "useTruststoreSpi": "ldapsOnly",
        "connectionTimeout": str(config.connection_timeout_ms),
    }
    for action in ("testConnection", "testAuthentication"):
        _request_json(
            session,
            "POST",
            endpoint,
            expected_statuses={204},
            json={"action": action, **connection},
        )


def _verify_access_groups(
    session: requests.Session,
    keycloak_url: str,
    realm_name: str,
    group_names: tuple[str, ...],
) -> None:
    _access_group_representations(
        session,
        keycloak_url,
        realm_name,
        group_names,
        brief_representation=True,
    )


def _access_group_representations(
    session: requests.Session,
    keycloak_url: str,
    realm_name: str,
    group_names: tuple[str, ...],
    *,
    brief_representation: bool,
    verify_paths: bool = False,
) -> dict[str, Resource]:
    realm = quote(realm_name, safe="")
    groups_url = f"{keycloak_url.rstrip('/')}/admin/realms/{realm}/groups"
    top_level_groups = _request_json(
        session,
        "GET",
        groups_url,
        expected_statuses={200},
        params={
            "briefRepresentation": "true",
            "populateHierarchy": "false",
            "max": "1000",
        },
    )
    access_group = _select_exact_group(top_level_groups, "access")
    access_id = access_group["id"]
    if verify_paths and (
        access_group.get("path") != "/access" or access_group.get("parentId") is not None
    ):
        raise ActiveDirectoryError("Keycloak /access group has an unexpected path or parent")
    children_url = f"{groups_url}/{quote(access_id, safe='')}/children"
    groups = {
        group_name: _get_exact_group(
            session,
            children_url,
            group_name,
            brief_representation=brief_representation,
        )
        for group_name in group_names
    }
    if verify_paths and (
        len({access_id, *(group["id"] for group in groups.values())}) != len(groups) + 1
        or any(
            group.get("path") != f"/access/{name}" or group.get("parentId") != access_id
            for name, group in groups.items()
        )
    ):
        raise ActiveDirectoryError("Keycloak canonical group has an unexpected ID, path or parent")
    return groups


def _get_exact_group(
    session: requests.Session,
    endpoint: str,
    group_name: str,
    *,
    brief_representation: bool,
) -> Resource:
    groups = _request_json(
        session,
        "GET",
        endpoint,
        expected_statuses={200},
        params={
            "search": group_name,
            "exact": "true",
            "briefRepresentation": str(brief_representation).lower(),
            "max": "2",
        },
    )
    return _select_exact_group(groups, group_name)


def _groups(groups: object) -> list[Resource]:
    if not isinstance(groups, list):
        raise ActiveDirectoryError("Keycloak returned invalid group data")
    seen = set()
    for group in groups:
        if not isinstance(group, dict):
            raise ActiveDirectoryError("Keycloak returned invalid group data")
        key, name = group.get("id"), group.get("name")
        if (
            not isinstance(key, str)
            or not key.strip()
            or key in seen
            or not isinstance(name, str)
            or not name.strip()
        ):
            raise ActiveDirectoryError("Keycloak returned invalid or ambiguous group data")
        seen.add(key)
    # Only id and name are guaranteed in brief group representations.
    return cast(list[Resource], groups)


def _select_exact_group(groups: object, group_name: str) -> Resource:
    matching = [group for group in _groups(groups) if group["name"] == group_name]
    if len(matching) != 1:
        debug_identifiers(group=group_name)
        raise ActiveDirectoryError("required Keycloak group does not exist or is ambiguous")
    return matching[0]


def _verify_directory_group_roles(
    session: requests.Session, groups_url: str, group_id: str
) -> None:
    roles = _request_json(
        session,
        "GET",
        f"{groups_url}/{quote(group_id, safe='')}/role-mappings",
        expected_statuses={200},
    )
    if not isinstance(roles, dict):
        raise ActiveDirectoryError("Keycloak returned invalid directory group role mappings")
    realm_roles = roles.get("realmMappings", [])
    client_roles = roles.get("clientMappings", {})
    if (
        not isinstance(realm_roles, list)
        or not isinstance(client_roles, dict)
        or realm_roles
        or client_roles
    ):
        raise ActiveDirectoryError("groups under /ldap_groups must not grant application roles")


def _directory_group_parent(
    session: requests.Session,
    keycloak_url: str,
    realm_name: str,
    *,
    create: bool = False,
) -> str:
    groups_url = f"{keycloak_url.rstrip('/')}/admin/realms/{quote(realm_name, safe='')}/groups"
    params = {
        "search": DIRECTORY_GROUP_PATH.removeprefix("/"),
        "exact": "true",
        "populateHierarchy": "false",
        "briefRepresentation": "false",
        "max": "2",
    }
    groups = _groups(
        _request_json(session, "GET", groups_url, expected_statuses={200}, params=params)
    )
    if groups == [] and create:
        _request_json(
            session,
            "POST",
            groups_url,
            expected_statuses={201, 204, 409},
            json={"name": DIRECTORY_GROUP_PATH.removeprefix("/")},
        )
        return _directory_group_parent(session, keycloak_url, realm_name)
    if (
        len(groups) != 1
        or groups[0]["name"] != DIRECTORY_GROUP_PATH.removeprefix("/")
        or groups[0].get("path") != DIRECTORY_GROUP_PATH
        or groups[0].get("parentId") is not None
    ):
        raise ActiveDirectoryError("Keycloak /ldap_groups has an unexpected ID, path or parent")
    parent_id = groups[0]["id"]
    _verify_directory_group_roles(session, groups_url, parent_id)
    first = 0
    seen_ids = {parent_id}
    while True:
        page = _request_json(
            session,
            "GET",
            f"{groups_url}/{quote(parent_id, safe='')}/children",
            expected_statuses={200},
            params={"first": str(first), "max": "100", "briefRepresentation": "false"},
        )
        children = _groups(page)
        for child in children:
            if (
                child["id"] in seen_ids
                or child.get("path") != f"{DIRECTORY_GROUP_PATH}/{child['name']}"
                or child.get("parentId") != parent_id
            ):
                raise ActiveDirectoryError("Keycloak directory group has an unexpected ID or path")
            seen_ids.add(child["id"])
            _verify_directory_group_roles(session, groups_url, child["id"])
        if len(children) < 100:
            return parent_id
        first += len(children)


def _verify_access_group_bindings(
    session: requests.Session,
    keycloak_url: str,
    realm_name: str,
    config: ActiveDirectoryConfig,
) -> None:
    groups = _access_group_representations(
        session,
        keycloak_url,
        realm_name,
        tuple(sorted(config.group_names)),
        brief_representation=False,
    )
    expected_dns = dict(zip(config.group_names, group_dns(config), strict=True))
    for group_name, group in groups.items():
        attributes = group.get("attributes")
        ldap_entry_dns = (
            attributes.get(LDAP_ENTRY_DN_ATTRIBUTE) if isinstance(attributes, dict) else None
        )
        if (
            not isinstance(ldap_entry_dns, list)
            or len(ldap_entry_dns) != 1
            or not isinstance(ldap_entry_dns[0], str)
            or not ldap_entry_dns[0]
        ):
            debug_identifiers(group=group_name)
            raise ActiveDirectoryError("Keycloak group has no verifiable LDAP entry DN")
        if ldap_entry_dns[0].casefold() != expected_dns[group_name].casefold():
            debug_identifiers(group=group_name)
            raise ActiveDirectoryError("Keycloak group is bound to an unexpected LDAP entry DN")


def _sync_group_mapper(
    session: requests.Session,
    keycloak_url: str,
    realm_name: str,
    provider_id: str,
    mapper_id: str,
    approved_group_count: int | None,
    *,
    allow_missing: bool = False,
) -> bool:
    endpoint = (
        f"{keycloak_url.rstrip('/')}/admin/realms/{quote(realm_name, safe='')}"
        f"/user-storage/{quote(provider_id, safe='')}/mappers/"
        f"{quote(mapper_id, safe='')}/sync"
    )
    result = _request_json(
        session,
        "POST",
        endpoint,
        expected_statuses={200},
        params={"direction": "fedToKeycloak"},
    )
    if not isinstance(result, dict):
        raise ActiveDirectoryError("Keycloak returned invalid group sync data")
    counts: dict[str, int] = {}
    for field in ("added", "updated", "removed", "failed"):
        value = result.get(field)
        if type(value) is not int or value < 0:
            raise ActiveDirectoryError("Keycloak returned invalid group sync data")
        counts[field] = value
    if counts["failed"] != 0 or counts["removed"] != 0:
        raise ActiveDirectoryError("Keycloak Active Directory group sync failed")
    processed = counts["added"] + counts["updated"]
    if allow_missing and approved_group_count == 1 and processed == 0:
        return False
    if approved_group_count is not None and processed != approved_group_count:
        raise ActiveDirectoryError("Keycloak Active Directory group sync failed")
    return True


def _verify_mapping_groups(
    session: requests.Session,
    keycloak_url: str,
    realm_name: str,
    config: ActiveDirectoryConfig,
    parent_ids: dict[str, str] | None = None,
    synchronized_sources: set[str] | None = None,
) -> dict[str, str]:
    parents = _access_group_representations(
        session,
        keycloak_url,
        realm_name,
        tuple(mapping.target_parent.removeprefix("/access/") for mapping in config.group_mappings),
        brief_representation=False,
        verify_paths=True,
    )
    actual_ids = {f"/access/{name}": group["id"] for name, group in parents.items()}
    if parent_ids is not None:
        if actual_ids != parent_ids:
            raise ActiveDirectoryError("Keycloak mapping parents changed during reconciliation")
        groups_url = f"{keycloak_url.rstrip('/')}/admin/realms/{quote(realm_name, safe='')}/groups"
        seen_ids = set(parent_ids.values())
        for mapping in config.group_mappings:
            if synchronized_sources is not None and mapping.source_name not in synchronized_sources:
                continue
            parent_id = parent_ids[mapping.target_parent]
            child = _get_exact_group(
                session,
                f"{groups_url}/{quote(parent_id, safe='')}/children",
                mapping.source_name,
                brief_representation=False,
            )
            child_id = child["id"]
            actual = _request_json(
                session,
                "GET",
                f"{groups_url}/{quote(child_id, safe='')}",
                expected_statuses={200},
            )
            expected = {
                "id": child_id,
                "name": mapping.source_name,
                "path": f"{mapping.target_parent}/{mapping.source_name}",
                "parentId": parent_id,
            }
            if (
                child_id in seen_ids
                or not isinstance(actual, dict)
                or any(
                    child.get(key) != value or actual.get(key) != value
                    for key, value in expected.items()
                )
            ):
                raise ActiveDirectoryError(
                    "Keycloak mapped child has an unexpected ID, name or path"
                )
            seen_ids.add(child_id)
    return actual_ids


def _managed_group_kind(component: _Component) -> Literal["mapping", "directory", "legacy"] | None:
    """A reserved name or subtype requires proof of ownership and read-only access."""
    name = component["name"]
    settings = component.get("config")
    if settings is None:
        raise ActiveDirectoryError("Keycloak mapper has invalid identity or configuration")
    subtype = component.get("subType")
    mapping = name.startswith(MAPPING_NAME_PREFIX) or subtype == MAPPING_OWNER_SUBTYPE
    directory = name == DIRECTORY_GROUP_MAPPER_NAME or subtype == DIRECTORY_GROUP_OWNER_SUBTYPE
    if not mapping and not directory and name != "approved groups":
        return None

    error = "reserved group mapper ownership or READ_ONLY mode is invalid"
    if component["providerId"] != "group-ldap-mapper" or settings.get("mode") != ["READ_ONLY"]:
        raise ActiveDirectoryError(error)
    if mapping:
        target = "/access/" + name.removeprefix(MAPPING_NAME_PREFIX)
        if (
            directory
            or subtype != MAPPING_OWNER_SUBTYPE
            or not GROUP_TARGET_PATTERN.fullmatch(target)
        ):
            raise ActiveDirectoryError(error)
        return "mapping"
    if directory:
        if (
            name != DIRECTORY_GROUP_MAPPER_NAME
            or subtype != DIRECTORY_GROUP_OWNER_SUBTYPE
            or settings.get("groups.path") != [DIRECTORY_GROUP_PATH]
        ):
            raise ActiveDirectoryError(error)
        return "directory"
    if subtype is not None or settings.get("groups.path") != ["/access"]:
        raise ActiveDirectoryError(error)
    return "legacy"


def _check_manual_paths(
    manual: list[_Component], *, mapping_mode: bool, directory_mode: bool
) -> None:
    for component in manual:
        paths = component.get("config", {}).get("groups.path", ["/"])
        if not isinstance(paths, list) or len(paths) != 1 or not isinstance(paths[0], str):
            raise ActiveDirectoryError("manual group mapper has an unverifiable groups path")
        path = "/" + paths[0].strip().strip("/")
        for enabled, root in ((mapping_mode, "/access"), (directory_mode, DIRECTORY_GROUP_PATH)):
            if enabled and (path in ("/", root) or path.startswith(root + "/")):
                raise ActiveDirectoryError(
                    f"manual group mapper overlaps {root}; review it before retrying"
                )


def _owned_group_mappers(
    session: requests.Session,
    components_url: str,
    provider_id: str,
    *,
    mapping_mode: bool,
    directory_mode: bool = False,
) -> list[_Component]:
    components = _get_components(
        session,
        components_url,
        name=None,
        parent=provider_id,
        component_type=LDAP_MAPPER_PROVIDER_TYPE,
    )
    owned = {}
    manual = []
    for component in components:
        kind = _managed_group_kind(component)
        if kind is None:
            if component.get("providerId") == "group-ldap-mapper":
                manual.append(component)
            continue
        name = component["name"]
        if name in owned:
            raise ActiveDirectoryError("duplicate managed group mappers exist")
        owned[name] = component
        mapping_mode |= kind == "mapping"
        directory_mode |= kind == "directory"
    if mapping_mode or directory_mode:
        _check_manual_paths(manual, mapping_mode=mapping_mode, directory_mode=directory_mode)
    return list(owned.values())


def _lookup_provider(
    session: requests.Session, keycloak_url: str, realm_name: str
) -> tuple[str, _Component | None]:
    realm_payload = _request_json(
        session,
        "GET",
        f"{keycloak_url.rstrip('/')}/admin/realms/{quote(realm_name, safe='')}",
        expected_statuses={200},
    )
    realm_id = realm_payload.get("id") if isinstance(realm_payload, dict) else None
    if not isinstance(realm_id, str) or not realm_id:
        raise ActiveDirectoryError("Keycloak realm has no ID")

    existing = _find_managed_component(
        _get_components(
            session,
            _component_url(keycloak_url, realm_name),
            name=MANAGED_PROVIDER_NAME,
            parent=realm_id,
            component_type=USER_STORAGE_PROVIDER_TYPE,
        ),
        MANAGED_PROVIDER_NAME,
    )
    if existing is not None and existing.get("providerId") != "ldap":
        raise ActiveDirectoryError(
            "reserved Active Directory provider name belongs to another type"
        )
    return realm_id, existing


def _disable_provider(session: requests.Session, components_url: str, existing: _Component) -> None:
    settings = existing.get("config")
    if not isinstance(settings, dict):
        raise ActiveDirectoryError("managed Active Directory provider has invalid config")
    if settings.get("enabled") == ["false"]:
        return
    disabled = {**existing, "config": {**settings, "enabled": ["false"]}}
    _update_component(session, components_url, existing["id"], disabled)


class _Provider(TypedDict):
    name: str
    parentId: str
    providerId: str
    providerType: str
    subType: str | None
    config: dict[str, list[str]]


@dataclass(frozen=True, repr=False)
class _ProviderPlan:
    desired: _Provider
    activate: _Provider | None
    owned_groups: list[_Component]
    parent_ids: dict[str, str] | None
    directory_parent_id: str | None


def _provider_states(
    config: ActiveDirectoryConfig, realm_id: str, subtype: str | None, *, transition: bool
) -> tuple[_Provider, _Provider | None]:
    enabled: _Provider = {
        "name": MANAGED_PROVIDER_NAME,
        "parentId": realm_id,
        "providerId": "ldap",
        "providerType": USER_STORAGE_PROVIDER_TYPE,
        "subType": MANAGED_PROVIDER_SUBTYPE if transition else subtype,
        "config": provider_config(config),
    }
    if not transition:
        return enabled, None
    # A disabled provider permits mapper sync but rejects imported-user authentication.
    # Persist the pending state in subType: arbitrary config is filtered on readback.
    disabled: _Provider = {
        **enabled,
        "subType": MAPPING_TRANSITION_SUBTYPE,
        "config": {**enabled["config"], "enabled": ["false"]},
    }
    return disabled, enabled


def _prepare_provider(
    session: requests.Session,
    keycloak_url: str,
    realm_name: str,
    realm_id: str,
    existing: _Component | None,
    config: ActiveDirectoryConfig,
) -> _ProviderPlan:
    subtype = existing.get("subType") if existing is not None else None
    if subtype not in (None, MANAGED_PROVIDER_SUBTYPE, MAPPING_TRANSITION_SUBTYPE):
        raise ActiveDirectoryError("managed Active Directory provider has an unmanaged subtype")

    parent_ids = None
    if config.group_mappings:
        parent_ids = _verify_mapping_groups(session, keycloak_url, realm_name, config)
    else:
        _verify_access_groups(session, keycloak_url, realm_name, tuple(sorted(config.group_names)))
    _preflight_connection(session, keycloak_url, realm_name, config)

    mapping_transition = (
        bool(config.group_mappings)
        or config.import_directory_groups
        or subtype == MAPPING_TRANSITION_SUBTYPE
    )
    owned_groups = []
    if existing is not None:
        owned_groups = _owned_group_mappers(
            session,
            _component_url(keycloak_url, realm_name),
            existing["id"],
            mapping_mode=mapping_transition,
            directory_mode=config.import_directory_groups,
        )
    mapping_transition |= any(mapper["name"] != "approved groups" for mapper in owned_groups)
    directory_parent_id = None
    if config.import_directory_groups:
        directory_parent_id = _directory_group_parent(
            session, keycloak_url, realm_name, create=True
        )

    desired, activate = _provider_states(config, realm_id, subtype, transition=mapping_transition)
    return _ProviderPlan(desired, activate, owned_groups, parent_ids, directory_parent_id)


def _upsert_provider(
    session: requests.Session,
    components_url: str,
    existing: _Component | None,
    desired: _Provider,
) -> str:
    if existing is None:
        existing = _create_component(session, components_url, desired)
    elif _component_needs_update(existing, desired) or existing.get("config", {}).get(
        "bindCredential"
    ) == [MASKED_SECRET]:
        # Keycloak masks component secrets on read, so always re-apply the supplied
        # credential to make rotations converge without exposing either value.
        existing = _update_component(session, components_url, existing["id"], desired)
    return existing["id"]


def _apply_mappers(
    session: requests.Session,
    components_url: str,
    provider_id: str,
    config: ActiveDirectoryConfig,
    owned_groups: list[_Component],
) -> list[tuple[str, DirectoryMapper]]:
    _remove_conflicting_full_name_mapper(session, components_url, provider_id)
    mappers = mapper_representations(provider_id, config)
    desired_names = {mapper["name"] for mapper in mappers}
    for obsolete in owned_groups:
        if obsolete["name"] in desired_names:
            continue
        _request_json(
            session,
            "DELETE",
            f"{components_url}/{quote(obsolete['id'], safe='')}",
            expected_statuses={204},
        )
        remaining = _get_components(
            session,
            components_url,
            name=obsolete["name"],
            parent=provider_id,
            component_type=LDAP_MAPPER_PROVIDER_TYPE,
        )
        if _find_managed_component(remaining, obsolete["name"]) is not None:
            raise ActiveDirectoryError("obsolete group mapper deletion was not persisted")

    group_mappers = []
    for mapper in mappers:
        mapper_id = _upsert_mapper(session, components_url, provider_id, mapper)
        if mapper["providerId"] == "group-ldap-mapper":
            group_mappers.append((mapper_id, mapper))
    if not group_mappers:
        raise ActiveDirectoryError("managed Active Directory group mapper is missing")
    return group_mappers


def _synchronize_groups(
    session: requests.Session,
    keycloak_url: str,
    realm_name: str,
    provider_id: str,
    config: ActiveDirectoryConfig,
    group_mappers: list[tuple[str, DirectoryMapper]],
    *,
    verify_readback: bool,
) -> set[str]:
    mappings_by_name = {mapping.mapper_name: mapping for mapping in config.group_mappings}
    synchronized_sources: set[str] = set()
    access_count = 1 if config.group_mappings else len(config.group_names)
    for mapper_id, mapper in group_mappers:
        directory_mapper = mapper["name"] == DIRECTORY_GROUP_MAPPER_NAME
        synchronized = _sync_group_mapper(
            session,
            keycloak_url,
            realm_name,
            provider_id,
            mapper_id,
            None if directory_mapper else access_count,
            allow_missing=bool(config.group_mappings) and not directory_mapper,
        )
        if verify_readback:
            _verify_component_readback(
                session, _component_url(keycloak_url, realm_name), mapper, expected_id=mapper_id
            )
        if not config.group_mappings or directory_mapper:
            continue
        mapping = mappings_by_name[mapper["name"]]
        if synchronized:
            synchronized_sources.add(mapping.source_name)
        else:
            logger.warning(
                "Active Directory group was not found; "
                "leaving its mapping configured for later discovery"
            )
            debug_identifiers(group=mapping.source_name)
    return synchronized_sources


def _verify_groups(
    session: requests.Session,
    keycloak_url: str,
    realm_name: str,
    config: ActiveDirectoryConfig,
    plan: _ProviderPlan,
    synchronized_sources: set[str],
) -> None:
    if config.group_mappings:
        _verify_mapping_groups(
            session, keycloak_url, realm_name, config, plan.parent_ids, synchronized_sources
        )
    else:
        _verify_access_group_bindings(session, keycloak_url, realm_name, config)
    if plan.directory_parent_id is not None and plan.directory_parent_id != _directory_group_parent(
        session, keycloak_url, realm_name
    ):
        raise ActiveDirectoryError("Keycloak /ldap_groups changed during reconciliation")


def _activate_provider(
    session: requests.Session,
    components_url: str,
    provider_id: str,
    plan: _ProviderPlan,
    expected_ids: set[str],
    *,
    directory_mode: bool,
) -> None:
    if plan.activate is None:
        return
    remaining = _owned_group_mappers(
        session, components_url, provider_id, mapping_mode=True, directory_mode=directory_mode
    )
    if {mapper["id"] for mapper in remaining} != expected_ids:
        raise ActiveDirectoryError("managed group mapper set changed during reconciliation")
    try:
        _update_component(session, components_url, provider_id, plan.activate)
    except (ActiveDirectoryError, requests.RequestException):
        # A PUT can succeed even if its response/readback is lost. Re-close the gate.
        try:
            _update_component(session, components_url, provider_id, plan.desired)
        except (ActiveDirectoryError, requests.RequestException) as exc:
            raise ActiveDirectoryError(
                "provider activation failed and disabling could not be verified; "
                "operator review required"
            ) from exc
        raise


def reconcile_active_directory(
    keycloak_url: str,
    realm_name: str,
    session: requests.Session,
    config: ActiveDirectoryConfig | None,
) -> None:
    components_url = _component_url(keycloak_url, realm_name)
    realm_id, existing = _lookup_provider(session, keycloak_url, realm_name)
    if config is None:
        if existing is not None:
            _disable_provider(session, components_url, existing)
        return
    plan = _prepare_provider(session, keycloak_url, realm_name, realm_id, existing, config)
    provider_id = _upsert_provider(session, components_url, existing, plan.desired)
    group_mappers = _apply_mappers(session, components_url, provider_id, config, plan.owned_groups)
    synchronized = _synchronize_groups(
        session,
        keycloak_url,
        realm_name,
        provider_id,
        config,
        group_mappers,
        verify_readback=plan.activate is not None,
    )
    _verify_groups(session, keycloak_url, realm_name, config, plan, synchronized)
    _activate_provider(
        session,
        components_url,
        provider_id,
        plan,
        {mapper_id for mapper_id, _ in group_mappers},
        directory_mode=config.import_directory_groups,
    )
