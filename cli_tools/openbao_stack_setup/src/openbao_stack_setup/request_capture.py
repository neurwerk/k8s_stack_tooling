"""Prepare the capture writer without granting access to saved capture keys."""

from openbao_stack_setup.client import OpenBaoClient, OpenBaoError


def prepare_capture_reader(client: OpenBaoClient, issuer: str, username: str, subject: str) -> None:
    """Grant only capture-key decryption to one subject from the selected client realm."""
    name = "request-capture-reader"
    auth = f"auth/{name}"
    mount = client._system_entries("sys/auth").get(f"{name}/")
    if mount is None:
        client._write(f"sys/{auth}", {"type": "jwt"})
    elif not isinstance(mount, dict) or mount.get("type") != "jwt":
        raise OpenBaoError("Capture reader auth mount has an incompatible type")
    config = client._request("GET", f"{auth}/config", allow_not_found=True)
    if config is not None and (
        not isinstance(config, dict)
        or not isinstance(data := config.get("data"), dict)
        or data.get("bound_issuer") not in (None, "", issuer)
        or data.get("oidc_discovery_url") not in (None, "", issuer)
    ):
        raise OpenBaoError("Refusing to replace another capture reader issuer")
    role_path = f"{auth}/role/reader"
    role = client._request("GET", role_path, allow_not_found=True)
    if role is not None and (
        not isinstance(role, dict)
        or not isinstance(previous := role.get("data"), dict)
        or previous.get("bound_subject") != subject
    ):
        raise OpenBaoError("Refusing to reassign the capture reader account")
    client._write(
        f"{auth}/config",
        {"oidc_discovery_url": issuer, "bound_issuer": issuer, "jwt_supported_algs": ["RS256"]},
    )
    client._write(
        role_path,
        {
            "role_type": "jwt",
            "user_claim": "sub",
            "bound_subject": subject,
            "bound_audiences": [name],
            "bound_claims": {"preferred_username": username, "azp": name},
            "token_policies": [name],
            "token_no_default_policy": True,
            "token_ttl": "5m",
            "token_max_ttl": "5m",
        },
    )
    client.write_policy(
        name, 'path "transit/decrypt/request-capture" { capabilities = ["update"] }\n'
    )


def prepare_capture_writer(client: OpenBaoClient) -> None:
    """Reconcile the non-exportable Transit key and the scoped Kubernetes writer role."""
    mount = client._system_entries("sys/mounts").get("transit/")
    if mount is None:
        client._write("sys/mounts/transit", {"type": "transit"})
    elif not isinstance(mount, dict) or mount.get("type") != "transit":
        raise OpenBaoError("Capture requires a Transit mount at transit/")

    path = "transit/keys/request-capture"
    if client._request("GET", path, allow_not_found=True) is None:
        client._write(path, {"type": "aes256-gcm96", "exportable": False})
    key = client._system_entries(path)
    if (
        key.get("type") != "aes256-gcm96"
        or key.get("derived") is not False
        or key.get("exportable") is not False
        or key.get("allow_plaintext_backup") is not False
    ):
        raise OpenBaoError("Capture Transit key has incompatible settings")

    role = "request-capture-writer"
    client.write_policy(
        role, 'path "transit/datakey/plaintext/request-capture" { capabilities = ["update"] }\n'
    )
    client._write(
        f"auth/kubernetes/role/{role}",
        {
            "bound_service_account_names": [role],
            "bound_service_account_namespaces": ["monitor-agentgateway-extproc"],
            "audience": "openbao",
            "token_policies": [role],
            "token_no_default_policy": True,
            "token_ttl": "5m",
            "token_max_ttl": "5m",
        },
    )
