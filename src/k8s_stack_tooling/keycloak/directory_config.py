"""Validate directory settings and derive the desired LDAP provider and mapper definitions."""

import re
import unicodedata
from dataclasses import dataclass, field
from typing import NotRequired, TypedDict
from urllib.parse import urlsplit

MAX_APPROVED_GROUP_NAME_LENGTH = 64
LDAP_MAPPER_PROVIDER_TYPE = "org.keycloak.storage.ldap.mappers.LDAPStorageMapper"
LDAP_ENTRY_DN_ATTRIBUTE = "LDAP_ENTRY_DN"
MAPPING_OWNER_SUBTYPE = "k8s-stack-tooling.group-mapping.v1"
MAPPING_NAME_PREFIX = "approved group: "
DIRECTORY_GROUP_MAPPER_NAME = "directory groups"
DIRECTORY_GROUP_OWNER_SUBTYPE = "k8s-stack-tooling.directory-groups.v1"
DIRECTORY_GROUP_PATH = "/ldap_groups"
APPROVED_GROUP_NAME_PATTERN = re.compile(r"^neurwerk-[a-z0-9](?:[a-z0-9.-]*[a-z0-9])?$")
GROUP_TARGET_PATTERN = re.compile(r"^/access/neurwerk-[a-z][a-z0-9-]{0,40}$")
CANONICAL_GROUP_PATHS = frozenset(
    f"/access/neurwerk-{name}"
    for name in (
        "api-key-admins",
        "keycloak-admins",
        "langfuse-admins",
        "opensearch-admins",
        "pii-admins",
        "platform-admins",
        "studio-users",
        "llm-all-users",
        "llm-default-users",
        "mcp-all-users",
        "mcp-default-users",
    )
)


def _contains_control_character(value: str) -> bool:
    return any(unicodedata.category(character) == "Cc" for character in value)


def _valid_literal(value: object) -> bool:
    return (
        isinstance(value, str)
        and 1 <= len(value) <= 64
        and value == value.strip()
        and not _contains_control_character(value)
    )


@dataclass(frozen=True)
class GroupMapping:
    source_name: str
    target_parent: str
    include_nested_members: bool = False

    def __post_init__(self) -> None:
        if type(self.include_nested_members) is not bool:
            raise ValueError("mapping includeNestedMembers must be a boolean")
        placeholders = ("replace", "placeholder", "changeme", "${", "{{", "<", ">")
        if not _valid_literal(self.source_name) or any(
            token in self.source_name.lower() for token in placeholders
        ):
            raise ValueError("mapping sourceName must be a real AD CN of 1-64 characters")
        if not isinstance(self.target_parent, str) or not GROUP_TARGET_PATTERN.fullmatch(
            self.target_parent
        ):
            raise ValueError("mapping targetParent must be an exact canonical /access group path")

    @property
    def mapper_name(self) -> str:
        return MAPPING_NAME_PREFIX + self.target_parent.removeprefix("/access/")


@dataclass(frozen=True)
class ActiveDirectoryConfig:
    connection_url: str
    users_dn: str
    groups_dn: str
    username_attribute: str
    group_names: tuple[str, ...]
    bind_dn: str
    bind_credential: str = field(repr=False)
    email_verified: bool = True
    group_mappings: tuple[GroupMapping, ...] = ()
    allow_insecure_ldap: bool = False
    connection_timeout_ms: int = 5000
    read_timeout_ms: int = 10000
    addon_group_targets: tuple[str, ...] = ()
    import_directory_groups: bool = False
    directory_group_exclude_prefixes: tuple[str, ...] = ()

    def __post_init__(self) -> None:
        _validate_connection(self)
        _validate_principals(self)
        _validate_directory_groups(self)
        _validate_access_groups(self)
        if not self.bind_credential.strip():
            raise ValueError("bind credential must not be empty")
        if not self.email_verified:
            raise ValueError("emailVerified must be true for Active Directory users")


def _valid_endpoint(url: str, allow_insecure: bool) -> bool:
    try:
        parsed = urlsplit(url)
        endpoint = parsed.scheme, parsed.port
    except ValueError:
        return False
    return (
        (endpoint == ("ldaps", 636) or (allow_insecure is True and endpoint == ("ldap", 389)))
        and bool(parsed.hostname)
        and parsed.username is None
        and parsed.password is None
        and not parsed.path
        and "?" not in url
        and "#" not in url
        and not any(character.isspace() for character in url)
        and not _contains_control_character(url)
    )


def _validate_connection(config: ActiveDirectoryConfig) -> None:
    if not _valid_endpoint(config.connection_url, config.allow_insecure_ldap):
        raise ValueError(
            "connection URL must be an explicit ldaps://host:636 URL (or ldap://host:389 "
            "with allowInsecureLdap true) without credentials, path, query, or fragment"
        )
    if type(config.allow_insecure_ldap) is not bool:
        raise ValueError("allowInsecureLdap must be a boolean")
    for name, value in (
        ("connection timeout", config.connection_timeout_ms),
        ("read timeout", config.read_timeout_ms),
    ):
        if type(value) is not int or not 1 <= value <= 10000:
            raise ValueError(f"{name} must be an integer from 1 to 10000 milliseconds")


def _validate_principals(config: ActiveDirectoryConfig) -> None:
    for label, value in (("users DN", config.users_dn), ("groups DN", config.groups_dn)):
        if value != value.strip() or "=" not in value or _contains_control_character(value):
            raise ValueError(f"{label} must be a non-empty distinguished name")
    principal = config.bind_dn
    parts = principal.split("@")
    upn = len(parts) == 2 and all(parts) and not any(c.isspace() for c in principal)
    if (
        principal != principal.strip()
        or _contains_control_character(principal)
        or ("=" not in principal and not upn)
    ):
        raise ValueError("bind DN must be a DN-like or UPN-like Active Directory principal")
    if config.username_attribute not in {"sAMAccountName", "userPrincipalName"}:
        raise ValueError("username attribute must be sAMAccountName or userPrincipalName")


def _validate_directory_groups(config: ActiveDirectoryConfig) -> None:
    if type(config.import_directory_groups) is not bool:
        raise ValueError("directoryGroups.enabled must be a boolean")
    prefixes = config.directory_group_exclude_prefixes
    if (
        not isinstance(prefixes, tuple)
        or not all(_valid_literal(prefix) for prefix in prefixes)
        or len({prefix.casefold() for prefix in prefixes}) != len(prefixes)
    ):
        raise ValueError(
            "directoryGroups.excludePrefixes must contain unique nonempty literal prefixes "
            "of at most 64 characters, without controls or outer whitespace"
        )


def _validate_access_groups(config: ActiveDirectoryConfig) -> None:
    mappings = config.group_mappings
    if bool(config.group_names) == bool(mappings):
        raise ValueError("exactly one nonempty groupNames or groupMappings list is required")
    sources = {mapping.source_name.casefold() for mapping in mappings}
    targets = {mapping.target_parent for mapping in mappings}
    if len(sources) != len(mappings) or len(targets) != len(mappings):
        raise ValueError("mapping sources (case-insensitive) and targets must be unique")
    approved = config.addon_group_targets
    if (
        not isinstance(approved, tuple)
        or any(not isinstance(t, str) or not GROUP_TARGET_PATTERN.fullmatch(t) for t in approved)
        or len(set(approved)) != len(approved)
    ):
        raise ValueError("addonGroupTargets must contain unique exact access group paths")
    if not targets <= CANONICAL_GROUP_PATHS | set(approved):
        raise ValueError("mapping targetParent requires explicit client approval")
    if len(set(config.group_names)) != len(config.group_names):
        raise ValueError("Active Directory group names must be unique")
    if any(
        len(name) > MAX_APPROVED_GROUP_NAME_LENGTH
        or APPROVED_GROUP_NAME_PATTERN.fullmatch(name) is None
        for name in config.group_names
    ):
        raise ValueError(
            "Active Directory group names must match "
            "^neurwerk-[a-z0-9](?:[a-z0-9.-]*[a-z0-9])?$ and be at most 64 characters"
        )


def _escape_ldap_filter(value: str) -> str:
    return "".join(
        {
            "\\": r"\5c",
            "*": r"\2a",
            "(": r"\28",
            ")": r"\29",
            "\x00": r"\00",
        }.get(character, character)
        for character in value
    )


def _escape_dn_value(value: str) -> str:
    escaped = value.replace("\\", r"\\").replace(",", r"\,")
    escaped = escaped.replace("+", r"\+").replace('"', r"\"")
    escaped = escaped.replace("<", r"\<").replace(">", r"\>")
    escaped = escaped.replace(";", r"\;").replace("=", r"\=")
    if escaped.startswith(" ") or escaped.startswith("#"):
        escaped = f"\\{escaped}"
    if escaped.endswith(" "):
        escaped = f"{escaped[:-1]}\\ "
    return escaped


def group_dns(config: ActiveDirectoryConfig) -> tuple[str, ...]:
    names = tuple(mapping.source_name for mapping in config.group_mappings) or config.group_names
    return tuple(f"CN={_escape_dn_value(group_name)},{config.groups_dn}" for group_name in names)


def _or_filter(attribute: str, values: tuple[str, ...]) -> str:
    clauses = "".join(f"({attribute}={_escape_ldap_filter(value)})" for value in values)
    return clauses if len(values) == 1 else f"(|{clauses})"


def _user_search_filter(config: ActiveDirectoryConfig) -> str:
    dns = group_dns(config)
    if not config.group_mappings:
        return _or_filter("memberOf", dns)
    clauses = []
    for mapping, dn in zip(config.group_mappings, dns, strict=True):
        # AD's matching-rule-in-chain follows nested group membership.
        attribute = (
            "memberOf:1.2.840.113556.1.4.1941:" if mapping.include_nested_members else "memberOf"
        )
        clauses.append(_or_filter(attribute, (dn,)))
    return clauses[0] if len(clauses) == 1 else f"(|{''.join(clauses)})"


def _directory_group_filter(config: ActiveDirectoryConfig) -> str:
    access_names = (
        tuple(mapping.source_name for mapping in config.group_mappings) or config.group_names
    )
    excluded = [f"(cn={_escape_ldap_filter(name)})" for name in access_names]
    excluded.extend(
        f"(cn={_escape_ldap_filter(prefix)}*)" for prefix in config.directory_group_exclude_prefixes
    )
    return f"(!(|{''.join(excluded)}))"


def provider_config(config: ActiveDirectoryConfig) -> dict[str, list[str]]:
    return {
        "allowKerberosAuthentication": ["false"],
        "authType": ["simple"],
        "batchSizeForSync": ["1000"],
        "bindCredential": [config.bind_credential],
        "bindDn": [config.bind_dn],
        "cachePolicy": ["NO_CACHE"],
        "changedSyncPeriod": ["-1"],
        "connectionPooling": ["true"],
        "connectionUrl": [config.connection_url],
        "connectionTimeout": [str(config.connection_timeout_ms)],
        "readTimeout": [str(config.read_timeout_ms)],
        "customUserSearchFilter": [_user_search_filter(config)],
        "debug": ["false"],
        "editMode": ["READ_ONLY"],
        "enabled": ["true"],
        "fullSyncPeriod": ["-1"],
        "importEnabled": ["true"],
        "pagination": ["true"],
        "priority": ["0"],
        "rdnLDAPAttribute": ["cn"],
        "searchScope": ["2"],
        "startTls": ["false"],
        "syncRegistrations": ["false"],
        "trustEmail": ["true"],
        "useKerberosForPasswordAuthentication": ["false"],
        "useTruststoreSpi": ["ldapsOnly"],
        "userObjectClasses": ["person, organizationalPerson, user"],
        "usernameLDAPAttribute": [config.username_attribute],
        "usersDn": [config.users_dn],
        "uuidLDAPAttribute": ["objectGUID"],
        "validatePasswordPolicy": ["false"],
        "vendor": ["ad"],
    }


class DirectoryMapper(TypedDict):
    name: str
    parentId: str
    providerId: str
    providerType: str
    subType: NotRequired[str]
    config: dict[str, list[str]]


def _group_mapper(
    provider_id: str,
    config: ActiveDirectoryConfig,
    *,
    name: str,
    path: str,
    ldap_filter: str,
    subtype: str | None = None,
    nested: bool = False,
) -> DirectoryMapper:
    # Explicit mappings use member attributes to avoid confusing equal CNs in other OUs.
    strategy = "GET_GROUPS_FROM_USER_MEMBEROF_ATTRIBUTE"
    if subtype:
        strategy = "LOAD_GROUPS_BY_MEMBER_ATTRIBUTE" + ("_RECURSIVELY" if nested else "")
    result: DirectoryMapper = {
        "name": name,
        "parentId": provider_id,
        "providerId": "group-ldap-mapper",
        "providerType": LDAP_MAPPER_PROVIDER_TYPE,
        "config": {
            "drop.non.existing.groups.during.sync": ["false"],
            "group.name.ldap.attribute": ["cn"],
            "group.object.classes": ["group"],
            "groups.dn": [config.groups_dn],
            "groups.ldap.filter": [ldap_filter],
            "groups.path": [path],
            "ignore.missing.groups": ["false"],
            "mapped.group.attributes": [] if subtype else [LDAP_ENTRY_DN_ATTRIBUTE],
            "membership.attribute.type": ["DN"],
            "membership.ldap.attribute": ["member"],
            "membership.user.ldap.attribute": [config.username_attribute],
            "memberof.ldap.attribute": ["memberOf"],
            "mode": ["READ_ONLY"],
            "preserve.group.inheritance": ["false"],
            "user.roles.retrieve.strategy": [strategy],
        },
    }
    if subtype:
        result["subType"] = subtype
    return result


def _user_mappers(provider_id: str, config: ActiveDirectoryConfig) -> list[DirectoryMapper]:
    attributes = (
        ("username", "username", config.username_attribute, "true", "false"),
        ("first name", "firstName", "givenName", "false", "true"),
        ("last name", "lastName", "sn", "false", "true"),
        ("email", "email", "mail", "false", "true"),
    )
    mappers: list[DirectoryMapper] = [
        {
            "name": name,
            "parentId": provider_id,
            "providerId": "user-attribute-ldap-mapper",
            "providerType": LDAP_MAPPER_PROVIDER_TYPE,
            "config": {
                "always.read.value.from.ldap": [always_read],
                "is.mandatory.in.ldap": [mandatory],
                "ldap.attribute": [ldap_attribute],
                "read.only": ["true"],
                "user.model.attribute": [model_attribute],
            },
        }
        for name, model_attribute, ldap_attribute, mandatory, always_read in attributes
    ]
    mappers.append(
        {
            "name": "MSAD account controls",
            "parentId": provider_id,
            "providerId": "msad-user-account-control-mapper",
            "providerType": LDAP_MAPPER_PROVIDER_TYPE,
            "config": {
                "always.read.enabled.value.from.ldap": ["true"],
                "ldap.password.policy.hints.enabled": ["false"],
            },
        }
    )
    return mappers


def mapper_representations(
    provider_id: str, config: ActiveDirectoryConfig
) -> tuple[DirectoryMapper, ...]:
    mappers = _user_mappers(provider_id, config)
    if not config.group_mappings:
        mappers.append(
            _group_mapper(
                provider_id,
                config,
                name="approved groups",
                path="/access",
                ldap_filter=_or_filter("cn", config.group_names),
            )
        )
    mappers.append(
        {
            # The similarly named hardcoded-ldap mapper writes an attribute back to LDAP.
            "name": "verified email",
            "parentId": provider_id,
            "providerId": "hardcoded-attribute-mapper",
            "providerType": LDAP_MAPPER_PROVIDER_TYPE,
            "config": {
                "attribute.value": ["true"],
                "user.model.attribute": ["emailVerified"],
            },
        }
    )
    if config.group_mappings:
        for mapping, source_dn in zip(config.group_mappings, group_dns(config), strict=True):
            mappers.append(
                _group_mapper(
                    provider_id,
                    config,
                    name=mapping.mapper_name,
                    path=mapping.target_parent,
                    subtype=MAPPING_OWNER_SUBTYPE,
                    nested=mapping.include_nested_members,
                    ldap_filter=(
                        f"(&(cn={_escape_ldap_filter(mapping.source_name)})"
                        f"(distinguishedName={_escape_ldap_filter(source_dn)}))"
                    ),
                )
            )
    if config.import_directory_groups:
        mappers.append(
            _group_mapper(
                provider_id,
                config,
                name=DIRECTORY_GROUP_MAPPER_NAME,
                path=DIRECTORY_GROUP_PATH,
                subtype=DIRECTORY_GROUP_OWNER_SUBTYPE,
                ldap_filter=_directory_group_filter(config),
            )
        )
    return tuple(mappers)
