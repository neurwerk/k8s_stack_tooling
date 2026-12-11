"""Verify the provisioned reader against a disposable loopback Keycloak server."""

import contextlib
import io
import os
import subprocess
from unittest.mock import patch

import requests

from k8s_stack_tooling.api.keycloak import get_admin_token
from k8s_stack_tooling.keycloak.scoped_oidc import reconcile


def main() -> None:
    base = "http://127.0.0.1:18080"
    realm = "reader-test"
    client = "request-capture-reader"
    callback = '["http://127.0.0.1/callback"]'
    password = os.environ["KC_BOOTSTRAP_ADMIN_PASSWORD"]
    admin = requests.Session()
    admin.trust_env = False
    admin.headers["Authorization"] = "Bearer " + get_admin_token(base, "test-admin", password)
    realms = f"{base}/admin/realms"
    admin.post(realms, json={"realm": realm, "enabled": True}, timeout=10).raise_for_status()
    root = f"{realms}/{realm}"
    user = admin.post(
        f"{root}/users", json={"username": "reader-user", "enabled": True}, timeout=10
    )
    user.raise_for_status()
    user_id = user.headers["Location"].rsplit("/", 1)[1]

    def get(path: str):
        response = admin.get(root + path, timeout=10)
        response.raise_for_status()
        return response.json()

    def assigned_roles():
        return {r["id"] for r in get(f"/users/{user_id}/role-mappings/realm/composite")}

    before = assigned_roles()
    assert before
    env = {
        **os.environ,
        "KC_INTERNAL_URL": base,
        "KC_REALM": realm,
        "KC_ADMIN_USER": "test-admin",
        "KC_ADMIN_PASSWORD": password,
        "KC_CLIENT_TYPE": "public",
        "KC_APPROVED_CLIENT_TYPE": "public",
        "KC_CLIENT_ID": client,
        "KC_REDIRECT_URIS": callback,
        "KC_APPROVED_REDIRECT_URIS": callback,
        "KC_WEB_ORIGINS": "[]",
        "KC_APPROVED_WEB_ORIGINS": "[]",
        "KC_REALM_ROLE_SCOPE": "[]",
        "KC_CLIENT_AUDIENCES": "[]",
        "KC_GATEWAY_ROLE_SCOPE": "[]",
        "KC_APPROVED_GATEWAY_ROLE_SCOPE": "[]",
        "KC_ROLE_CLAIM": "addon_roles",
        "KC_REFRESH_TOKEN_ROTATION_ENABLED": "true",
    }
    with patch.dict(os.environ, env), contextlib.redirect_stdout(io.StringIO()):
        reconcile()
    # Verify the packaged entry point also accepts the fully reconciled state.
    subprocess.run(["upsert-scoped-oidc-client"], env=env, check=True, timeout=45)
    client_id = get(f"/clients?clientId={client}")[0]["id"]
    path = f"/clients/{client_id}"
    config = get(path)
    assert config["enabled"] and config["publicClient"] and not config["fullScopeAllowed"]
    assert config["attributes"]["pkce.code.challenge.method"] == "S256"
    assert config["attributes"]["post.logout.redirect.uris"] == "-"
    assert config["redirectUris"] == ["http://127.0.0.1/callback"] and not config.get("webOrigins")
    assert not get(path + "/default-client-scopes") and not get(path + "/optional-client-scopes")
    assert not get(path + "/scope-mappings/realm/composite")
    assert assigned_roles() == before

    evaluate = path + "/evaluate-scopes/generate-example-"
    query = f"?scope=openid&userId={user_id}"
    identity = get(evaluate + "id-token" + query)
    access = get(evaluate + "access-token" + query)
    assert identity["sub"] == user_id and identity["preferred_username"] == "reader-user"
    assert identity["azp"] == client and identity["aud"] in (client, [client])
    assert not access.get("aud")
    for token in (identity, access):
        assert not {"realm_access", "resource_access", "addon_roles", "email"} & token.keys()


if __name__ == "__main__":
    main()
