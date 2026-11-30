from __future__ import annotations

import json
from unittest.mock import MagicMock, patch

import pytest

from k8s_stack_tooling.keycloak.upsert_active_directory import (
    config_from_environment,
    main,
)


def _enabled_environment() -> dict[str, str]:
    return {
        "KC_ACTIVE_DIRECTORY_ENABLED": "true",
        "KC_ACTIVE_DIRECTORY_CONNECTION_URL": "ldaps://directory.example.com:636",
        "KC_ACTIVE_DIRECTORY_USERS_DN": "OU=People,DC=example,DC=com",
        "KC_ACTIVE_DIRECTORY_GROUPS_DN": "OU=Access,DC=example,DC=com",
        "KC_ACTIVE_DIRECTORY_USERNAME_ATTRIBUTE": "sAMAccountName",
        "KC_ACTIVE_DIRECTORY_GROUP_NAMES": ('["neurwerk-studio-users", "neurwerk-studio-admins"]'),
        "KC_ACTIVE_DIRECTORY_BIND_DN": ("CN=Keycloak,OU=Service Accounts,DC=example,DC=com"),
        "KC_ACTIVE_DIRECTORY_BIND_CREDENTIAL": "do-not-log-this",
        "KC_ACTIVE_DIRECTORY_EMAIL_VERIFIED": "true",
        "KC_ACTIVE_DIRECTORY_ADDON_GROUP_TARGETS": "[]",
    }


def test_disabled_environment_needs_no_other_active_directory_values() -> None:
    assert config_from_environment({"KC_ACTIVE_DIRECTORY_ENABLED": "false"}) is None
    assert config_from_environment({}) is None


@pytest.mark.parametrize("mapped", [False, True])
@pytest.mark.parametrize("insecure", [False, True])
def test_enabled_environment_builds_valid_config(mapped: bool, insecure: bool) -> None:
    environment = _enabled_environment()
    if mapped:
        environment["KC_ACTIVE_DIRECTORY_GROUP_NAMES"] = "[]"
        environment["KC_ACTIVE_DIRECTORY_GROUP_MAPPINGS"] = (
            '[{"sourceName":"CORP_USERS","targetParent":"/access/neurwerk-studio-users"}]'
        )
    if insecure:
        environment["KC_ACTIVE_DIRECTORY_CONNECTION_URL"] = "ldap://corp.example:389"
        environment["KC_ACTIVE_DIRECTORY_ALLOW_INSECURE_LDAP"] = "true"
        environment["KC_ACTIVE_DIRECTORY_CONNECTION_TIMEOUT_MS"] = "2000"
        environment["KC_ACTIVE_DIRECTORY_READ_TIMEOUT_MS"] = "3000"
    config = config_from_environment(environment)

    assert config is not None
    assert config.connection_url == environment["KC_ACTIVE_DIRECTORY_CONNECTION_URL"]
    assert config.allow_insecure_ldap is insecure
    assert config.connection_timeout_ms == (2000 if insecure else 5000)
    assert config.read_timeout_ms == (3000 if insecure else 10000)
    assert config.group_names == (
        ()
        if mapped
        else (
            "neurwerk-studio-users",
            "neurwerk-studio-admins",
        )
    )
    if mapped:
        assert config.group_mappings[0].source_name == "CORP_USERS"
        assert config.group_mappings[0].target_parent == "/access/neurwerk-studio-users"
    assert config.email_verified is True
    assert config.import_directory_groups is False
    assert "do-not-log-this" not in repr(config)


@pytest.mark.parametrize("value", [True, False, "false", 1, None])
def test_nested_members_requires_json_boolean(value: object) -> None:
    environment = _enabled_environment()
    environment["KC_ACTIVE_DIRECTORY_GROUP_NAMES"] = "[]"
    environment["KC_ACTIVE_DIRECTORY_GROUP_MAPPINGS"] = json.dumps(
        [
            {
                "sourceName": "TEAM",
                "targetParent": "/access/neurwerk-studio-users",
                "includeNestedMembers": value,
            }
        ]
    )
    if isinstance(value, bool):
        config = config_from_environment(environment)
        assert config is not None and config.group_mappings[0].include_nested_members is value
    else:
        with pytest.raises(SystemExit):
            config_from_environment(environment)


def test_enabled_environment_accepts_upn_bind_principal() -> None:
    environment = _enabled_environment()
    environment["KC_ACTIVE_DIRECTORY_BIND_DN"] = "keycloak-bind@example.com"

    config = config_from_environment(environment)

    assert config is not None
    assert config.bind_dn == "keycloak-bind@example.com"


@pytest.mark.parametrize(
    "approval",
    [
        None,
        "[]",
        "invalid",
        "null",
        "[1]",
        '["/access/custom"]',
        '["/access/neurwerk-sample-users", "/access/neurwerk-sample-users"]',
    ],
)
def test_unapproved_addon_inventory_fails_before_authentication(approval: str | None) -> None:
    environment = {
        **_enabled_environment(),
        "KC_INTERNAL_URL": "https://keycloak.example.com",
        "KC_REALM": "platform",
        "KC_ACTIVE_DIRECTORY_GROUP_NAMES": "[]",
        "KC_ACTIVE_DIRECTORY_GROUP_MAPPINGS": (
            '[{"sourceName":"CORP_SAMPLE","targetParent":"/access/neurwerk-sample-users"}]'
        ),
    }
    if approval is None:
        del environment["KC_ACTIVE_DIRECTORY_ADDON_GROUP_TARGETS"]
    else:
        environment["KC_ACTIVE_DIRECTORY_ADDON_GROUP_TARGETS"] = approval
    with (
        patch.dict("os.environ", environment, clear=True),
        patch("k8s_stack_tooling.keycloak.upsert_active_directory.wait_for_service") as wait,
        patch("k8s_stack_tooling.keycloak.upsert_active_directory.get_admin_token") as token,
        patch("k8s_stack_tooling.keycloak.upsert_active_directory.requests.Session") as session,
    ):
        with pytest.raises(SystemExit):
            main()
        wait.assert_not_called()
        token.assert_not_called()
        session.assert_not_called()


def test_approved_addon_inventory_reaches_reconciliation() -> None:
    environment = {
        **_enabled_environment(),
        "KC_INTERNAL_URL": "https://keycloak.example.com",
        "KC_REALM": "platform",
        "KC_ADMIN_USER": "admin",
        "KC_ADMIN_PASSWORD": "fixture-password",
        "KC_ACTIVE_DIRECTORY_GROUP_NAMES": "[]",
        "KC_ACTIVE_DIRECTORY_GROUP_MAPPINGS": (
            '[{"sourceName":"CORP_SAMPLE","targetParent":"/access/neurwerk-sample-users"}]'
        ),
        "KC_ACTIVE_DIRECTORY_ADDON_GROUP_TARGETS": '["/access/neurwerk-sample-users"]',
        "KC_ACTIVE_DIRECTORY_DIRECTORY_GROUPS_ENABLED": "true",
        "KC_ACTIVE_DIRECTORY_DIRECTORY_GROUPS_EXCLUDE_PREFIXES": json.dumps(
            ["Platform_", "Ops*(West)\\"]
        ),
    }
    with (
        patch.dict("os.environ", environment, clear=True),
        patch("k8s_stack_tooling.keycloak.upsert_active_directory.wait_for_service"),
        patch("k8s_stack_tooling.keycloak.upsert_active_directory.get_admin_token"),
        patch("k8s_stack_tooling.keycloak.upsert_active_directory.requests.Session"),
        patch(
            "k8s_stack_tooling.keycloak.upsert_active_directory.reconcile_active_directory"
        ) as reconcile,
    ):
        main()
        reconcile.assert_called_once()
        config = reconcile.call_args.args[3]
        assert config.addon_group_targets == ("/access/neurwerk-sample-users",)
        assert config.group_mappings[0].target_parent == config.addon_group_targets[0]
        assert config.import_directory_groups is True
        assert config.directory_group_exclude_prefixes == ("Platform_", "Ops*(West)\\")


@pytest.mark.parametrize(
    ("name", "value", "message"),
    [
        ("KC_ACTIVE_DIRECTORY_ENABLED", "yes", "must be true or false"),
        ("KC_ACTIVE_DIRECTORY_DIRECTORY_GROUPS_ENABLED", "yes", "must be true or false"),
        ("KC_ACTIVE_DIRECTORY_DIRECTORY_GROUPS_EXCLUDE_PREFIXES", "invalid", "JSON array"),
        ("KC_ACTIVE_DIRECTORY_DIRECTORY_GROUPS_EXCLUDE_PREFIXES", "null", "JSON array"),
        ("KC_ACTIVE_DIRECTORY_DIRECTORY_GROUPS_EXCLUDE_PREFIXES", "[1]", "JSON array"),
        ("KC_ACTIVE_DIRECTORY_DIRECTORY_GROUPS_EXCLUDE_PREFIXES", '[""]', "literal prefixes"),
        ("KC_ACTIVE_DIRECTORY_GROUP_NAMES", "studio-users", "JSON array"),
        ("KC_ACTIVE_DIRECTORY_GROUP_NAMES", '["ok", 1]', "JSON array"),
        ("KC_ACTIVE_DIRECTORY_EMAIL_VERIFIED", "false", "emailVerified"),
        ("KC_ACTIVE_DIRECTORY_BIND_CREDENTIAL", "", "is required"),
        ("KC_ACTIVE_DIRECTORY_ALLOW_INSECURE_LDAP", "yes", "must be true or false"),
        ("KC_ACTIVE_DIRECTORY_CONNECTION_URL", "ldap://corp.example:389", "allowInsecureLdap"),
        ("KC_ACTIVE_DIRECTORY_CONNECTION_URL", " ldaps://corp.example:636", "connection URL"),
        ("KC_ACTIVE_DIRECTORY_GROUP_NAMES", "[]", "exactly one"),
        ("KC_ACTIVE_DIRECTORY_GROUP_MAPPINGS", "invalid", "JSON array"),
        ("KC_ACTIVE_DIRECTORY_GROUP_MAPPINGS", "null", "JSON array"),
        ("KC_ACTIVE_DIRECTORY_GROUP_MAPPINGS", '["CORP_USERS"]', "JSON array"),
        (
            "KC_ACTIVE_DIRECTORY_GROUP_MAPPINGS",
            '[{"sourceName":4,"targetParent":"/access"}]',
            "JSON array",
        ),
        ("KC_ACTIVE_DIRECTORY_GROUP_MAPPINGS", '[{"sourceName":"CORP_USERS"}]', "JSON array"),
        (
            "KC_ACTIVE_DIRECTORY_GROUP_MAPPINGS",
            '[{"sourceName":"CORP_USERS","targetParent":"/access/neurwerk-studio-users","extra":true}]',
            "JSON array",
        ),
        (
            "KC_ACTIVE_DIRECTORY_GROUP_MAPPINGS",
            '[{"sourceName":"CORP_USERS","targetParent":"/access/neurwerk-studio-users"}]',
            "exactly one",
        ),
    ],
)
def test_invalid_environment_fails_without_printing_credentials(
    name: str, value: str, message: str, caplog: pytest.LogCaptureFixture
) -> None:
    environment = _enabled_environment()
    environment[name] = value

    with pytest.raises(SystemExit):
        config_from_environment(environment)

    assert message in caplog.text
    assert "do-not-log-this" not in caplog.text


@patch("k8s_stack_tooling.keycloak.upsert_active_directory.reconcile_active_directory")
@patch("k8s_stack_tooling.keycloak.upsert_active_directory.requests.Session")
@patch("k8s_stack_tooling.keycloak.upsert_active_directory.get_admin_token")
@patch("k8s_stack_tooling.keycloak.upsert_active_directory.wait_for_service")
@patch("k8s_stack_tooling.keycloak.upsert_active_directory.os.environ")
def test_main_reconciles_disabled_provider_without_secret_environment(
    environment: MagicMock,
    wait_for_service: MagicMock,
    get_admin_token: MagicMock,
    session_factory: MagicMock,
    reconcile: MagicMock,
) -> None:
    environment.__getitem__.side_effect = {
        "KC_INTERNAL_URL": "https://keycloak.example.com",
        "KC_REALM": "platform",
        "KC_ADMIN_USER": "admin",
        "KC_ADMIN_PASSWORD": "admin-password",
    }.__getitem__
    environment.get.side_effect = {
        "KC_ACTIVE_DIRECTORY_ENABLED": "false",
        "KC_HEALTH_PORT": "9000",
    }.get
    session = MagicMock()
    session_factory.return_value.__enter__.return_value = session
    get_admin_token.return_value = "token"

    main()

    wait_for_service.assert_called_once_with(
        "https://keycloak.example.com:9000/health/ready",
        prefix="keycloak-active-directory",
    )
    get_admin_token.assert_called_once_with(
        "https://keycloak.example.com", "admin", "admin-password"
    )
    session.headers.update.assert_called_once_with({"Authorization": "Bearer token"})
    reconcile.assert_called_once_with("https://keycloak.example.com", "platform", session, None)
