import base64
import hashlib
import json
import sys
from urllib.parse import parse_qs, urlsplit

import httpx
import pytest
import requests.certs
from k8s_stack_tooling.request_capture import archive

from keycloak_users import auth, capture_reader

CLIENT = "request-capture-reader"
BAO = "https://127.0.0.1:18200"
PLAINTEXT = b'{"stage":"synthetic-private-record"}\n'


@pytest.fixture
def sealed_archive(tmp_path, monkeypatch):
    path = tmp_path / "capture.sealed"
    key = base64.b64encode(bytes(range(32))).decode()
    with monkeypatch.context() as setup:
        setup.setattr(
            archive, "_transit", lambda *args: {"plaintext": key, "ciphertext": "wrapped"}
        )
        archive.write_capture(path, [PLAINTEXT], address=BAO, token="fixture-writer")
    return path, key


def install_identity_services(realm, monkeypatch, case, calls):
    issuer = realm.profile.issuer
    authorization = {}
    id_token = ""

    def authorize(profile, url, state):
        authorization.update(parse_qs(urlsplit(url).query))
        assert authorization["client_id"] == [CLIENT]
        assert authorization["redirect_uri"] == [profile.callback]
        assert authorization["state"] == [state]
        assert authorization["scope"] == ["openid"]
        assert authorization["code_challenge_method"] == ["S256"]
        return "one-time-code"

    def respond(_transport, request):
        nonlocal id_token
        url = str(request.url)
        if url == issuer + "/.well-known/openid-configuration":
            return httpx.Response(
                200,
                json={
                    "issuer": issuer,
                    "authorization_endpoint": issuer + "/auth",
                    "token_endpoint": issuer + "/token",
                    "jwks_uri": issuer + "/certs",
                },
            )
        if url == issuer + "/certs":
            return realm.handle(request)
        if url == issuer + "/token":
            form = parse_qs(request.content.decode())
            verifier = form["code_verifier"][0]
            digest = hashlib.sha256(verifier.encode()).digest()
            assert authorization["code_challenge"] == [
                base64.urlsafe_b64encode(digest).rstrip(b"=").decode()
            ]
            assert form == {
                "grant_type": ["authorization_code"],
                "client_id": [CLIENT],
                "code": ["one-time-code"],
                "code_verifier": [verifier],
                "redirect_uri": authorization["redirect_uri"],
            }
            nonce = "another-session" if case == "wrong nonce" else authorization["nonce"][0]
            id_token = realm.signed_token(aud=CLIENT, azp=CLIENT, nonce=nonce, resource_access={})
            return httpx.Response(200, json={"id_token": id_token})
        assert url == f"{BAO}/v1/auth/{CLIENT}/login"
        assert request.method == "POST"
        assert json.loads(request.content) == {"jwt": id_token, "role": "reader"}
        calls.append("login")
        if case == "login denied":
            return httpx.Response(403, text="private-upstream-error")
        policies = [CLIENT, "default"] if case == "extra policy" else [CLIENT]
        return httpx.Response(
            200, json={"auth": {"client_token": "reader-token", "policies": policies}}
        )

    monkeypatch.setattr(auth, "wait_for_code", authorize)
    monkeypatch.setattr(httpx.HTTPTransport, "handle_request", respond)


@pytest.mark.parametrize(
    ("case", "expected_calls"),
    [
        ("success", ["login", "decrypt"]),
        ("wrong nonce", []),
        ("login denied", ["login"]),
        ("extra policy", ["login"]),
        ("tampered archive", ["login", "decrypt"]),
    ],
)
def test_workstation_reader(case, expected_calls, realm, sealed_archive, monkeypatch, capsysbinary):
    path, key = sealed_archive
    if case == "tampered archive":
        data = path.read_bytes()
        path.write_bytes(data[:-1] + bytes([data[-1] ^ 1]))
    calls = []
    install_identity_services(realm, monkeypatch, case, calls)

    def decrypt(address, token, action, payload):
        assert (address, token, action, payload) == (
            BAO,
            "reader-token",
            "decrypt",
            {"ciphertext": "wrapped"},
        )
        calls.append("decrypt")
        return {"plaintext": key}

    monkeypatch.setattr(archive, "_transit", decrypt)
    monkeypatch.setenv("BAO_TOKEN", "ambient-token")
    monkeypatch.setenv("BAO_CACERT", "unused")
    monkeypatch.setenv("no_proxy", "")
    monkeypatch.setattr(
        sys,
        "argv",
        [
            "request-capture-login-read",
            str(path),
            "--server",
            realm.profile.server_url,
            "--realm",
            realm.profile.realm,
            "--bao-port",
            "18200",
            "--bao-ca",
            requests.certs.where(),
        ],
    )
    if case == "success":
        capture_reader.main()
    else:
        with pytest.raises(SystemExit) as exc:
            capture_reader.main()
        assert exc.value.code != 0
    assert calls == expected_calls
    stdout, stderr = capsysbinary.readouterr()
    assert stdout == (PLAINTEXT if case == "success" else b"")
    for sensitive in [
        b"eyJ",  # JSON Web Token header
        PLAINTEXT,
        b"reader-token",
        b"ambient-token",
        b"private-upstream-error",
    ]:
        assert sensitive not in stderr
