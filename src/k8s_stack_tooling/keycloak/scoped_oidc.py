"""Converge a browser OIDC client with explicit realm and gateway role scopes."""

from dataclasses import dataclass
from urllib.parse import quote

from k8s_stack_tooling.keycloak.identity import (
    RESERVED_CLAIMS,
    RESERVED_CLIENT_IDS,
    Identified,
    validate_browser_url,
)
from k8s_stack_tooling.keycloak.oidc_config import (
    BrowserConfig,
    browser_config,
    browser_mappers,
    browser_urls,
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
    check_mappings,
    checked_resources,
    identified,
    mapper_matches,
    mismatch,
    pairs,
    record,
    records,
    run_command,
)

__all__ = ["RESERVED_CLIENT_IDS", "browser_urls", "main", "reconcile", "validate_browser_url"]


@dataclass(frozen=True)
class BrowserState:
    config: BrowserConfig
    mappers: list[Mapper]
    scopes: dict[str, str]
    roles: RoleMappings


def _identity_scopes(realm: Realm) -> dict[str, str]:
    scopes = records(realm.call("/client-scopes"), "OIDC client scope")
    required = ("basic", "profile", "email")
    result = {}
    for name in required:
        matches = [scope for scope in scopes if scope.get("name") == name]
        if len(matches) != 1 or matches[0].get("protocol") != "openid-connect":
            raise RuntimeError("Required OIDC client scope lookup mismatch")
        key = matches[0].get("id")
        if not isinstance(key, str) or not key.strip():
            raise RuntimeError("Required OIDC client scope lookup mismatch")
        result[key] = name
    if len(result) != len(required):
        raise RuntimeError("Ambiguous OIDC client scope IDs")
    return result


def _resolve_roles(realm: Realm, config: BrowserConfig) -> RoleMappings:
    roles = [realm.role(name) for name in config.realm_roles]
    if not config.gateway_roles:
        return RoleMappings(roles, {})
    gateway = realm.lookup("agentgateway")
    if not gateway:
        raise RuntimeError("Gateway client lookup mismatch")
    gateway_roles = [realm.role(name, gateway) for name in config.gateway_roles]
    return RoleMappings(roles, {gateway: gateway_roles})


def _unsafe_composites(
    realm: Realm, role: Identified, allowed: set[str], visited: set[str]
) -> set[str]:
    """Return the path to the first broader grant, including any assigned descendant."""
    key = role["id"]
    if key in visited or not role.get("composite"):
        return set()
    visited.add(key)
    # A composite may span role containers where names need not be unique.
    children = identified(
        realm.call(f"/roles-by-id/{quote(key, safe='')}/composites"), "composite role"
    )
    if any(child["id"] not in allowed for child in children):
        return {key}
    for child in children:
        unsafe = _unsafe_composites(realm, child, allowed, visited)
        if unsafe:
            return unsafe | {key}
    return set()


def _mapped_ids(data: object) -> set[str]:
    # Composite exposure depends on the role ID, even in a brief mapping with no name.
    mappings = record(data, "role mapping")
    roles = identified(mappings.get("realmMappings", []), "realm role")
    clients = record(mappings.get("clientMappings", {}), "client mapping")
    for item in clients.values():
        mapped = record(item, "mapped client")
        roles.extend(identified(mapped.get("mappings", []), "client role"))
    return {role["id"] for role in roles}


def _assigned_ids(client: Client) -> set[str]:
    realm = client.realm
    assigned = _mapped_ids(realm.call(client.path + "/scope-mappings"))
    for kind in SCOPE_KINDS:
        for key in client.attachments(kind):
            root = "/client-scopes/" + quote(key, safe="")
            assigned |= _mapped_ids(realm.call(root + "/scope-mappings"))
    return assigned


def _check_composites(realm: Realm, client: Client | None, roles: RoleMappings) -> None:
    allowed = roles.ids
    for group in (roles.realm, *roles.clients.values()):
        for role in group:
            unsafe = _unsafe_composites(realm, role, allowed, set())
            if not unsafe:
                continue
            if client and (
                unsafe & _assigned_ids(client) or client.read().get("fullScopeAllowed") is True
            ):
                client.disable()
            raise ScopeDriftError("Composite role broadens OIDC scope")


def _check_shared_mappers(mappers: list[dict[str, object]], name: str, claim: str) -> None:
    if name == "basic":
        subjects = [m for m in mappers if m.get("protocolMapper") == "oidc-sub-mapper"]
        if (
            len(subjects) != 1
            or subjects[0].get("protocol") != "openid-connect"
            or record(subjects[0].get("config", {}), "subject").get("access.token.claim") != "true"
        ):
            raise ScopeDriftError("Basic client scope must preserve the access token subject")
    protected = RESERVED_CLAIMS | {claim.split(".")[0], "realm_access"}
    for mapper in mappers:
        config = record(mapper.get("config", {}), "shared mapper config")
        field = config.get("claim.name", "")
        if not isinstance(field, str):
            raise RuntimeError("Invalid shared mapper claim")
        if field.split(".")[0] in protected or mapper.get("protocolMapper") not in {
            "oidc-sub-mapper",
            "oidc-usersessionmodel-note-mapper",
            "oidc-usermodel-property-mapper",
            "oidc-usermodel-attribute-mapper",
            "oidc-full-name-mapper",
        }:
            raise ScopeDriftError("Attached client scope conflicts with OIDC permission mappers")


def _check_shared_scope(realm: Realm, state: BrowserState, key: str) -> None:
    # Attachment responses are brief; verify identity against the canonical scope.
    root = "/client-scopes/" + quote(key, safe="")
    definition = realm.call(root)
    name = state.scopes[key]
    if (
        not isinstance(definition, dict)
        or definition.get("id") != key
        or definition.get("name") != name
        or definition.get("protocol") != "openid-connect"
    ):
        raise ScopeDriftError("Identity client scope readback mismatch")
    mappings = record(realm.call(root + "/scope-mappings"), "shared scope")
    effective = checked_resources(
        realm.call(root + "/scope-mappings/realm/composite"), "effective shared scope"
    )
    clients = record(mappings.get("clientMappings", {}), "shared client mappings")
    if not pairs(effective) <= pairs(state.roles.realm) or any(
        record(item, "shared client").get("mappings") for item in clients.values()
    ):
        raise ScopeDriftError("Attached client scope broadens OIDC role access")
    mappers = records(realm.call(root + MAPPERS), "shared mapper")
    _check_shared_mappers(mappers, name, state.config.claim)


def _preflight(
    realm: Realm, client: Client | None, config: BrowserConfig, mappers: list[Mapper]
) -> BrowserState:
    # An unrestricted client is already unsafe, even if a later prerequisite read fails.
    if client and client.read().get("fullScopeAllowed") is True:
        client.disable()
    scopes = {} if config.reader else _identity_scopes(realm)
    roles = _resolve_roles(realm, config)
    _check_composites(realm, client, roles)
    state = BrowserState(config, mappers, scopes, roles)
    for key in scopes:
        try:
            _check_shared_scope(realm, state, key)
        except ScopeDriftError:
            if client and any(key in client.attachments(kind) for kind in SCOPE_KINDS):
                client.disable()
            raise
    return state


def _check_client(client: Client, config: BrowserConfig, enabled: bool) -> None:
    actual = client.read()
    key = mismatch(actual, {**config.client_fields(), "enabled": enabled})
    if key:
        raise ScopeDriftError(f"Client readback mismatch: {key}")
    key = mismatch(record(actual.get("attributes", {}), "client attributes"), config.attributes())
    if key:
        raise ScopeDriftError(f"Client attribute readback mismatch: {key}")
    if not config.public and client.secret() != config.secret:
        raise ScopeDriftError("Client secret readback mismatch")


def _check_state(client: Client, state: BrowserState, enabled: bool) -> None:
    _check_client(client, state.config, enabled)
    mappers = client.mappers()
    labels = {state.config.realm_mapper: "Role", state.config.gateway_mapper: "Gateway role"}
    for desired in state.mappers:
        actual = mappers.get(desired["name"])
        if actual is None or not mapper_matches(actual, desired):
            label = labels.get(desired["name"], "Audience")
            raise ScopeDriftError(label + " mapper readback mismatch")
    if len(mappers) != len(state.mappers):
        raise ScopeDriftError("Protocol mapper allowlist readback mismatch")
    check_mappings(client.realm, client.path + "/scope-mappings", state.roles)
    for kind in SCOPE_KINDS:
        attached = client.attachments(kind)
        wanted = set(state.scopes) if kind == "default-client-scopes" else set()
        if attached != wanted:
            raise ScopeDriftError("Client scope attachment readback mismatch")
        for key in attached:
            _check_shared_scope(client.realm, state, key)


def _apply_mappers(client: Client, state: BrowserState) -> None:
    path = client.path + MAPPERS
    mappers = client.mappers()
    desired_names = {mapper["name"] for mapper in state.mappers}
    for name, item in mappers.items():
        if name in desired_names:
            continue
        if (
            item.get("protocolMapper") != "oidc-audience-mapper"
            and name != state.config.gateway_mapper
            and not (state.config.reader and name == state.config.realm_mapper)
        ):
            raise ScopeDriftError("Unexpected role claim mapper")
        client.realm.call(path + "/" + quote(item["id"], safe=""), "DELETE")
    for desired in state.mappers:
        current = mappers.get(desired["name"])
        if current is None:
            client.realm.call(path, "POST", desired)
        elif not mapper_matches(current, desired):
            target = path + "/" + quote(current["id"], safe="")
            client.realm.call(target, "PUT", {**desired, "id": current["id"]})


def _apply(realm: Realm, client: Client | None, state: BrowserState) -> Client:
    # Never use the generic upsert helper: it temporarily enables full scope.
    config = state.config
    body = {**config.client_fields(), "enabled": False, "attributes": config.attributes()}
    if not config.public:
        body["secret"] = config.secret
    if client is None:
        realm.call("/clients", "POST", body)
        uuid = realm.lookup(config.client_id)
        if not uuid:
            raise RuntimeError("OIDC client lookup mismatch")
        client = Client(realm, uuid, config.reader)
    else:
        client.disable()
    realm.call(client.path, "PUT", body)
    client.apply_attachments(set(state.scopes))
    apply_mappings(realm, client.path + "/scope-mappings", state.roles, reread=False)
    _apply_mappers(client, state)
    return client


def reconcile() -> None:
    config = browser_config()
    mappers = browser_mappers(config)
    realm = Realm.login()
    uuid = realm.lookup(config.client_id)
    client = Client(realm, uuid, config.reader) if uuid else None
    state = _preflight(realm, client, config, mappers)
    if client:
        try:
            _check_state(client, state, True)
            return  # A fully verified no-op never interrupts login or refresh.
        except ScopeDriftError:
            pass
    client = _apply(realm, client, state)
    _check_state(client, state, False)
    try:
        client.toggle(True)
        _check_client(client, config, True)
    except (Exception, SystemExit):
        client.disable()
        raise


def main() -> None:
    run_command(
        reconcile,
        "Scoped OIDC reconciliation or readback failed",
        "Scoped OIDC client and effective-role mapper verified",
    )


if __name__ == "__main__":
    main()
