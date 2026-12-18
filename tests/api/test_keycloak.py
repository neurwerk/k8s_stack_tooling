"""Tests for Keycloak API helpers."""

from __future__ import annotations

from unittest.mock import patch

import pytest

from k8s_stack_tooling.api.keycloak import (
    add_audience_mapper,
    assign_service_account_realm_roles,
    assign_service_account_role,
    assign_user_groups_api,
    send_user_actions_email_api,
    upsert_client,
    upsert_client_roles,
    upsert_composite_roles_api,
    upsert_groups_api,
    upsert_realm_api,
    upsert_realm_role_composites_api,
    upsert_realm_roles_api,
    upsert_user_api,
)
from k8s_stack_tooling.keycloak import admin, upsert_user
from k8s_stack_tooling.keycloak.admin import _find_or_create_group_path


@pytest.mark.parametrize("status", [201, 204])
@pytest.mark.parametrize(
    ("login", "email"),
    [(None, None), ("client-brand", None), (None, "neurwerk"), ("keycloak.v2", "keycloak")],
)
def test_upsert_realm_optional_themes(status: int, login: str | None, email: str | None) -> None:
    environment = {"KC_REALM_DISPLAY_NAME": "Example"}
    if login is not None:
        environment["KC_REALM_LOGIN_THEME"] = login
    if email is not None:
        environment["KC_REALM_EMAIL_THEME"] = email
    with (
        patch.dict("os.environ", environment, clear=True),
        patch.object(admin, "realm_exists", return_value=status == 204),
        patch.object(admin, "request", return_value=(status, {})) as request,
    ):
        upsert_realm_api("http://keycloak", "token", "realm")

    request.assert_called_once()
    assert request.call_args.kwargs["method"] == ("PUT" if status == 204 else "POST")
    body = request.call_args.kwargs["body"]
    for field, theme in (("loginTheme", login), ("emailTheme", email)):
        if theme is None:
            assert field not in body
        else:
            assert body[field] == theme


@pytest.mark.parametrize("variable", ["KC_REALM_LOGIN_THEME", "KC_REALM_EMAIL_THEME"])
@pytest.mark.parametrize("theme", ["", " \t", "../theme", "a..b", "a/b", "a\\b", "theme "])
def test_upsert_realm_rejects_invalid_themes(variable: str, theme: str) -> None:
    with (
        patch.dict("os.environ", {"KC_REALM_DISPLAY_NAME": "Example", variable: theme}, clear=True),
        patch.object(admin, "request") as request,
        pytest.raises(SystemExit, match="^1$"),
    ):
        upsert_realm_api("http://keycloak", "token", "realm")
    request.assert_not_called()


def test_find_group_path_requests_all_subgroups() -> None:
    """Do not hide an existing subgroup behind Keycloak's pagination default."""
    with patch.object(admin, "request") as request:
        request.side_effect = [
            (200, [{"id": "access-id", "name": "access"}]),
            (200, [{"id": "studio-id", "name": "studio-users"}]),
        ]

        group_id = _find_or_create_group_path(
            "http://keycloak", "token", "realm", "/access/studio-users"
        )

    assert group_id == "studio-id"
    assert request.call_args_list[1].args[0].endswith("/groups/access-id/children?max=1000")


def test_find_group_path_accepts_concurrent_creation_after_reread() -> None:
    """Treat a create conflict as success only when the desired sibling now exists."""
    with patch.object(admin, "request") as request:
        request.side_effect = [
            (200, [{"id": "access-id", "name": "access"}]),
            (200, []),
            (409, {"errorMessage": "Sibling group already exists"}),
            (200, [{"id": "studio-id", "name": "studio-users"}]),
        ]

        group_id = _find_or_create_group_path(
            "http://keycloak", "token", "realm", "/access/studio-users"
        )

    assert group_id == "studio-id"


@pytest.mark.parametrize(
    "lookup",
    [
        (None, None),
        (401, {}),
        (403, []),
        (503, None),
        (204, []),
        (200, None),
        (200, {}),
        (200, [None]),
        (200, [{"clientId": "client"}]),
        (200, [{"clientId": "client", "id": " "}]),
        (200, [{"clientId": "client", "id": 123}]),
        (200, [{"id": "uuid"}]),
        (200, [{"id": "uuid", "clientId": "another"}]),
        (200, [{"id": "uuid", "clientId": "Client"}]),
        (200, [{"id": "one", "clientId": "client"}, {"id": "two", "clientId": "client"}]),
    ],
)
def test_client_lookup_failure_never_creates_or_updates(lookup: tuple[int | None, object]) -> None:
    with (
        patch.object(admin, "request", return_value=lookup) as request,
        pytest.raises(SystemExit, match="^1$"),
    ):
        upsert_client("http://keycloak", "token", "realm", "client", [], [])
    assert [call.kwargs.get("method", "GET") for call in request.call_args_list] == ["GET"]


@pytest.mark.parametrize("exists", [False, True])
def test_upsert_client_sends_desired_secret_on_create_and_update(exists: bool) -> None:
    """Only a successful empty search permits creation; an exact match permits update."""
    match = (200, [{"id": "uuid", "clientId": "client"}])
    with patch.object(admin, "request") as request:
        request.side_effect = [match, (204, {})] if exists else [(200, []), (201, {}), match]
        result = upsert_client(
            "http://keycloak",
            "token",
            "realm",
            "client",
            ["https://app/callback"],
            ["https://app"],
            "confidential",
            "desired-secret",
        )

    assert result == "uuid"
    writes = [call for call in request.call_args_list if call.kwargs.get("method", "GET") != "GET"]
    assert [call.kwargs["method"] for call in writes] == ["PUT" if exists else "POST"]
    body = writes[0].kwargs["body"]
    assert body["secret"] == "desired-secret"
    assert body["fullScopeAllowed"] is True


def test_upsert_client_uses_exact_url_lists_without_secret() -> None:
    """Preserve each URL and add every origin to the logout allowlist."""
    redirect_uris = [
        "https://app/callback",
        "https://admin.app/api/admin/callback",
    ]
    web_origins = ["https://app", "https://admin.app"]
    with (
        patch.object(admin, "client_exists", return_value=(True, "uuid")),
        patch.object(admin, "request", return_value=(204, {})) as request,
    ):
        upsert_client(
            "http://keycloak",
            "token",
            "realm",
            "client",
            redirect_uris,
            web_origins,
        )

    body = request.call_args.kwargs["body"]
    assert "secret" not in body
    assert body["fullScopeAllowed"] is True
    assert body["redirectUris"] == redirect_uris
    assert body["webOrigins"] == web_origins
    assert body["attributes"]["post.logout.redirect.uris"] == ("https://app/*##https://admin.app/*")


def test_add_audience_mapper_creates_missing_audience() -> None:
    """Use a unique mapper name so each configured audience is added."""
    with patch.object(admin, "request") as request:
        request.side_effect = [
            (
                200,
                [
                    {
                        "protocolMapper": "oidc-audience-mapper",
                        "config": {"included.client.audience": "realm-management"},
                    }
                ],
            ),
            (201, {}),
        ]

        add_audience_mapper(
            "http://keycloak", "token", "realm", "client", "keycloak-api-key-bridge"
        )

    assert request.call_count == 2
    assert request.call_args.kwargs["body"] == {
        "name": "audience-keycloak-api-key-bridge",
        "protocol": "openid-connect",
        "protocolMapper": "oidc-audience-mapper",
        "config": {
            "included.client.audience": "keycloak-api-key-bridge",
            "id.token.claim": "false",
            "access.token.claim": "true",
        },
    }


def test_add_audience_mapper_skips_existing_audience() -> None:
    """Do not create a duplicate when a mapper already targets the audience."""
    with patch.object(admin, "request") as request:
        request.return_value = (
            200,
            [
                {
                    "protocolMapper": "oidc-audience-mapper",
                    "config": {"included.client.audience": "keycloak-api-key-bridge"},
                }
            ],
        )

        add_audience_mapper(
            "http://keycloak", "token", "realm", "client", "keycloak-api-key-bridge"
        )

    request.assert_called_once()


def test_add_audience_mapper_exits_when_existing_mappers_cannot_be_listed() -> None:
    """Fail the Job so Helm retries instead of silently omitting an audience."""
    with patch.object(admin, "request", return_value=(500, {})):
        with pytest.raises(SystemExit):
            add_audience_mapper(
                "http://keycloak", "token", "realm", "client", "keycloak-api-key-bridge"
            )


def test_add_audience_mapper_accepts_a_concurrent_creation() -> None:
    """Accept a conflict only after re-reading the exact required mapper."""
    mapper = {
        "protocolMapper": "oidc-audience-mapper",
        "config": {"included.client.audience": "keycloak-api-key-bridge"},
    }
    with patch.object(admin, "request") as request:
        request.side_effect = [(200, []), (409, {}), (200, [mapper])]

        add_audience_mapper(
            "http://keycloak", "token", "realm", "client", "keycloak-api-key-bridge"
        )

    assert request.call_count == 3


def test_add_audience_mapper_exits_when_conflict_does_not_create_required_mapper() -> None:
    """Do not report success when a conflicting mapper targets another audience."""
    with patch.object(admin, "request") as request, pytest.raises(SystemExit):
        request.side_effect = [
            (200, []),
            (409, {}),
            (
                200,
                [
                    {
                        "protocolMapper": "oidc-audience-mapper",
                        "config": {"included.client.audience": "different-client"},
                    }
                ],
            ),
        ]

        add_audience_mapper(
            "http://keycloak", "token", "realm", "client", "keycloak-api-key-bridge"
        )


def test_upsert_client_roles_creates_only_missing_roles() -> None:
    """Client role reconciliation must not duplicate an existing permission."""
    with patch.object(admin, "request") as request:
        request.side_effect = [
            (200, [{"id": "llm", "name": "llm:invoke"}]),
            (201, {}),
        ]

        upsert_client_roles(
            "http://keycloak",
            "token",
            "realm",
            "agentgateway-id",
            "agentgateway",
            ["llm:invoke", "model:private:invoke"],
        )

    assert request.call_count == 2
    assert request.call_args.kwargs["body"] == {"name": "model:private:invoke"}


def test_assign_service_account_role_verifies_the_mapping() -> None:
    """An accepted assignment must be visible before the Job can succeed."""
    with patch.object(admin, "request") as request:
        request.side_effect = [
            (200, {"id": "service-account"}),
            (200, [{"id": "realm-management", "clientId": "realm-management"}]),
            (200, [{"id": "view-users", "name": "view-users"}]),
            (204, {}),
            (200, [{"id": "view-users"}]),
        ]

        assign_service_account_role(
            "http://keycloak", "token", "realm", "client", "realm-management", "view-users"
        )


def test_assign_service_account_role_fails_when_the_mapping_is_missing() -> None:
    """A successful write response alone is not authorization convergence."""
    with patch.object(admin, "request") as request, pytest.raises(SystemExit):
        request.side_effect = [
            (200, {"id": "service-account"}),
            (200, [{"id": "realm-management", "clientId": "realm-management"}]),
            (200, [{"id": "view-users", "name": "view-users"}]),
            (204, {}),
            (200, []),
        ]
        assign_service_account_role(
            "http://keycloak", "token", "realm", "client", "realm-management", "view-users"
        )
    assert request.call_count == 5


def test_assign_service_account_realm_roles_verifies_all_mappings() -> None:
    """Every declared realm role must be read back after assignment."""
    with patch.object(admin, "request") as request:
        request.side_effect = [
            (200, {"id": "service-account"}),
            (200, [{"id": "admin", "name": "api-key-admin"}]),
            (204, {}),
            (200, [{"id": "admin", "name": "api-key-admin"}]),
        ]
        assign_service_account_realm_roles(
            "http://keycloak", "token", "realm", "client", ["api-key-admin"]
        )


@pytest.mark.parametrize(
    "lookup",
    [
        (403, None),
        (503, {}),
        (200, {"name": "desired", "clientRole": True, "containerId": "client-id"}),
        (200, {"id": "role", "name": "other", "clientRole": True, "containerId": "client-id"}),
        (200, {"id": "role", "name": "desired", "clientRole": True, "containerId": "other"}),
    ],
)
def test_failed_role_lookup_preserves_stale_composite(lookup: tuple[int, object]) -> None:
    stale = {"id": "stale-id", "name": "stale", "clientRole": True, "containerId": "client-id"}
    with patch.object(admin, "request") as request, pytest.raises(SystemExit):
        request.side_effect = [
            (200, [{"id": "client-id", "clientId": "client"}]),
            (200, {"id": "parent-id", "name": "parent", "clientRole": False}),
            (200, [stale]),
            lookup,
        ]
        upsert_composite_roles_api(
            "http://keycloak", "token", "realm", "parent", "client", ["desired"]
        )
    assert [call.kwargs.get("method", "GET") for call in request.call_args_list] == ["GET"] * 4
    assert request.call_args.args[0].endswith("/clients/client-id/roles/desired")


def test_upsert_composite_roles_fails_when_mutation_does_not_converge() -> None:
    """Composite role updates are producers and must fail closed."""
    with patch.object(admin, "request") as request, pytest.raises(SystemExit):
        request.side_effect = [
            (200, [{"id": "client-id", "clientId": "realm-management"}]),
            (200, {"id": "parent", "name": "keycloak-admin", "clientRole": False}),
            (200, []),
            (
                200,
                {
                    "id": "view-users",
                    "name": "view-users",
                    "clientRole": True,
                    "containerId": "client-id",
                },
            ),
            (204, {}),
            (200, []),
        ]
        upsert_composite_roles_api(
            "http://keycloak",
            "token",
            "realm",
            "keycloak-admin",
            "realm-management",
            ["view-users"],
        )
    assert request.call_count == 6


def test_upsert_realm_roles_verifies_created_roles() -> None:
    """Role creation must be observable before reconciliation reports success."""
    with patch.object(admin, "request") as request:
        request.side_effect = [
            (200, [{"id": "existing", "name": "existing-role"}]),
            (201, {}),
            (200, [{"id": "role", "name": "studio-user"}]),
        ]
        upsert_realm_roles_api("http://keycloak", "token", "realm", ["studio-user"])


def test_upsert_realm_role_composites_replaces_stale_realm_composites() -> None:
    """Composite roles must converge instead of accumulating stale grants."""
    parent = {"id": "parent-id", "name": "platform-admin"}
    child = {"id": "child-id", "name": "studio-user"}
    stale = {
        "id": "stale-id",
        "name": "obsolete-role",
        "clientRole": False,
        "containerId": "realm-id",
    }
    with patch.object(admin, "request") as request:
        request.side_effect = [
            (200, {"id": "realm-id", "realm": "realm"}),
            (200, [parent, child, {"id": "stale-id", "name": "obsolete-role"}]),
            (200, [stale]),
            (204, {}),
            (204, {}),
        ]

        upsert_realm_role_composites_api(
            "http://keycloak",
            "token",
            "realm",
            {"platform-admin": ["studio-user"]},
        )

    assert request.call_args_list[3].kwargs["body"] == [stale]
    assert request.call_args_list[4].kwargs["body"] == [child]


def test_upsert_realm_role_composites_scoped_ownership_preserves_foreign_grants() -> None:
    """Independent reconcilers remove only their own stale grants."""
    parent = {"id": "parent", "name": "platform-admin"}
    owned = {"id": "owned", "name": "addon-admin"}
    foreign = {"id": "foreign", "name": "other-admin"}
    current = [
        {**owned, "clientRole": False, "containerId": "realm-id"},
        {**foreign, "clientRole": False, "containerId": "realm-id"},
    ]
    with patch.object(admin, "request") as request:
        request.side_effect = [
            (200, {"id": "realm-id", "realm": "realm"}),
            (200, [parent, owned, foreign]),
            (200, current),
            (204, {}),
        ]
        upsert_realm_role_composites_api(
            "http://keycloak",
            "token",
            "realm",
            {"platform-admin": []},
            {"platform-admin": ["addon-admin"]},
        )
    assert len(request.call_args_list) == 4
    assert request.call_args_list[3].kwargs["body"] == [current[0]]

    with patch.object(admin, "request") as request, pytest.raises(SystemExit):
        upsert_realm_role_composites_api(
            "http://keycloak",
            "token",
            "realm",
            {"platform-admin": ["other-admin"]},
            {"platform-admin": ["addon-admin"]},
        )
    request.assert_not_called()

    with patch.object(admin, "request") as request, pytest.raises(SystemExit):
        request.side_effect = [
            (200, {"id": "realm-id", "realm": "realm"}),
            (200, [parent, owned, foreign]),
            (
                200,
                [
                    {**owned, "clientRole": True, "containerId": "realm-id"},
                ],
            ),
        ]
        upsert_realm_role_composites_api(
            "http://keycloak",
            "token",
            "realm",
            {"platform-admin": []},
            {"platform-admin": ["addon-admin"]},
        )
    assert len(request.call_args_list) == 3

    with patch.object(admin, "request") as request, pytest.raises(SystemExit):
        request.side_effect = [
            (200, {"id": "realm-id", "realm": "realm"}),
            (200, [parent, owned, foreign]),
            (200, [{**owned, "clientRole": False, "containerId": "other-realm-id"}]),
        ]
        upsert_realm_role_composites_api(
            "http://keycloak",
            "token",
            "realm",
            {"platform-admin": []},
            {"platform-admin": ["addon-admin"]},
        )
    assert len(request.call_args_list) == 3


def test_upsert_realm_role_composites_requires_realm_id_before_mutating() -> None:
    with patch.object(admin, "request") as request, pytest.raises(SystemExit):
        request.return_value = (200, {"realm": "realm"})
        upsert_realm_role_composites_api(
            "http://keycloak", "token", "realm", {"platform-admin": ["studio-user"]}
        )
    request.assert_called_once()


@pytest.mark.parametrize(
    "siblings",
    [
        [{"name": "access"}],
        [{"id": "first", "name": "access"}, {"id": "second", "name": "access"}],
        [{"id": "first", "name": "other"}, {"id": "first", "name": "another"}],
    ],
)
def test_invalid_group_lookup_never_creates_a_group(siblings: list[dict[str, str]]) -> None:
    with patch.object(admin, "request") as request, pytest.raises(SystemExit):
        request.side_effect = [(200, []), (200, siblings)]
        upsert_groups_api("http://keycloak", "token", "realm", {"/access": {}}, set())
    assert [call.kwargs.get("method", "GET") for call in request.call_args_list] == ["GET", "GET"]
    assert "/groups?" in request.call_args.args[0]


@pytest.mark.parametrize("roles", ["llm:invoke", ["unknown"]])
def test_invalid_later_group_grant_prevents_all_group_writes(roles: object) -> None:
    groups = {
        "/first": {"realmRoles": ["studio-user"]},
        "/later": {"clientRoles": {"agentgateway": roles}},
    }
    with patch.object(admin, "request") as request, pytest.raises(SystemExit):
        request.side_effect = [
            (200, [{"id": "studio-id", "name": "studio-user"}]),
            (200, [{"id": "gateway-id", "clientId": "agentgateway"}]),
            (200, [{"id": "invoke-id", "name": "llm:invoke"}]),
            (200, []),
            (201, None),
        ]
        upsert_groups_api("http://keycloak", "token", "realm", groups, {"studio-user"})
    assert all(call.kwargs.get("method", "GET") == "GET" for call in request.call_args_list)


def test_upsert_groups_maps_realm_and_agentgateway_roles() -> None:
    """Access groups own both application roles and Gateway permissions."""
    studio_user = {"id": "studio-user-id", "name": "studio-user"}
    llm_invoke = {"id": "llm-id", "name": "llm:invoke"}
    with (
        patch.object(admin, "_find_or_create_group_path", return_value="group-id"),
        patch.object(admin, "find_client_uuid", return_value="agentgateway-id"),
        patch.object(admin, "request") as request,
    ):
        request.side_effect = [
            (200, [studio_user]),
            (200, [llm_invoke]),
            (200, []),
            (204, {}),
            (200, []),
            (204, {}),
        ]

        upsert_groups_api(
            "http://keycloak",
            "token",
            "realm",
            {
                "/access/studio-users": {
                    "realmRoles": ["studio-user"],
                    "clientRoles": {"agentgateway": ["llm:invoke"]},
                }
            },
            {"studio-user"},
        )

    assert request.call_args_list[3].kwargs["body"] == [studio_user]
    assert request.call_args_list[5].kwargs["body"] == [llm_invoke]


def test_assign_user_groups_uses_group_membership_not_direct_role_mappings() -> None:
    """Human bootstrap identities are assigned only through access groups."""
    with (
        patch.object(admin, "_find_or_create_group_path", return_value="group-id"),
        patch.object(admin, "request", return_value=(204, {})) as request,
    ):
        assign_user_groups_api(
            "http://keycloak",
            "token",
            "realm",
            "user-id",
            "neurwerk-admin",
            ["/access/platform-admins"],
        )

    assert request.call_args.args[0].endswith("/users/user-id/groups/group-id")
    assert request.call_args.kwargs["method"] == "PUT"


@pytest.mark.parametrize(
    ("level", "verified", "show_identifiers"),
    [
        ("", "", False),
        ("DEBUG", "", False),
        ("INFO", "2000000000", False),
        ("DEBUG", "not-a-time", False),
        ("DEBUG", "1999999100", False),
        ("DEBUG", "2000000001", False),
        ("DEBUG", "1999999999", True),
    ],
)
def test_user_job_limits_assignment_diagnostics(
    level: str, verified: str, show_identifiers: bool, capsys: pytest.CaptureFixture[str]
) -> None:
    environment = {
        "KC_INTERNAL_URL": "https://private-host.example.test?token=private-query",
        "KC_REALM": "private-realm",
        "KC_ADMIN_USER": "private-admin",
        "KC_ADMIN_PASSWORD": "private-password",
        "KC_INITIAL_USER_USERNAME": "sample-user",
        "KC_INITIAL_USER_EMAIL": "private-email@example.test",
        "KC_INITIAL_USER_FIRST_NAME": "private-first",
        "KC_INITIAL_USER_LAST_NAME": "private-last",
        "KC_INITIAL_USER_GROUPS": '["/sample-group", "/private-unrelated"]',
        "KC_INITIAL_USER_REQUIRED_ACTIONS": '["private-action"]',
        "PROVISIONING_LOG_LEVEL": level,
        "PROVISIONING_ADMIN_ONLY_LOGS_VERIFIED_AT": verified,
    }
    with (
        patch.dict("os.environ", environment, clear=True),
        patch("k8s_stack_tooling.api.http.time.time", return_value=2000000000),
        patch("k8s_stack_tooling.api.http.request", return_value=(200, {})),
        patch.object(admin, "request") as request,
        pytest.raises(SystemExit, match="^1$"),
    ):
        request.side_effect = [
            (200, {"access_token": "private-token"}),
            (200, [{"id": "private-uuid", "username": "sample-user"}]),
            (204, None),
            (200, [{"id": "private-id", "name": "sample-group"}]),
            (403, {"error": "private-untrusted-code", "message": "private-body"}),
        ]
        upsert_user.main()

    captured = capsys.readouterr()
    output = captured.out + captured.err
    assert "User group assignment" in output and "HTTP 403" in output and "forbidden" in output
    assert ("sample-user" in output) is show_identifiers
    assert ("/sample-group" in output) is show_identifiers
    assert "private-" not in output and "Traceback" not in output


def test_upsert_user_creates_passwordless_unverified_user() -> None:
    """Initial human onboarding must not create or distribute a password."""
    with (
        patch.object(admin, "_find_or_create_group_path", return_value="group-id"),
        patch.object(admin, "request") as request,
    ):
        request.side_effect = [
            (200, []),
            (201, {}),
            (200, [{"id": "user-id", "username": "admin"}]),
            (204, {}),
        ]
        upsert_user_api(
            "http://keycloak",
            "token",
            "realm",
            "Admin",
            "admin@example.test",
            "Admin",
            "User",
            ["/access/platform-admins"],
            ["VERIFY_EMAIL", "UPDATE_PASSWORD", "CONFIGURE_TOTP"],
        )

    body = request.call_args_list[1].kwargs["body"]
    assert body["emailVerified"] is False
    assert body["requiredActions"] == ["VERIFY_EMAIL", "UPDATE_PASSWORD", "CONFIGURE_TOTP"]
    assert "credentials" not in body


def test_send_user_actions_email_sends_remaining_actions_with_lifespan() -> None:
    """Resend lets Keycloak issue the token and never exposes it to tooling."""
    with patch.object(admin, "request") as request:
        request.side_effect = [
            (200, [{"id": "user-id", "username": "admin"}]),
            (200, {"id": "user-id", "requiredActions": ["VERIFY_EMAIL", "CONFIGURE_TOTP"]}),
            (204, {}),
        ]
        send_user_actions_email_api("http://keycloak", "token", "realm", "Admin", 1800)

    call = request.call_args
    assert call.args[0].endswith("/users/user-id/execute-actions-email?lifespan=1800")
    assert call.kwargs["body"] == ["VERIFY_EMAIL", "CONFIGURE_TOTP"]


def test_action_email_stops_at_mismatched_username() -> None:
    with patch.object(admin, "request") as request, pytest.raises(SystemExit):
        request.return_value = (200, [{"id": "other-id", "username": "other"}])
        send_user_actions_email_api("http://keycloak", "token", "realm", "Admin", 1800)
    assert request.call_count == 1


def test_send_user_actions_email_refuses_users_with_no_pending_actions() -> None:
    with patch.object(admin, "request") as request, pytest.raises(SystemExit):
        request.side_effect = [
            (200, [{"id": "user-id", "username": "admin"}]),
            (200, {"id": "user-id", "requiredActions": []}),
        ]
        send_user_actions_email_api("http://keycloak", "token", "realm", "admin", 1800)
    assert request.call_count == 2
