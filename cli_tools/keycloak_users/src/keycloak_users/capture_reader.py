"""Read a sealed capture on a workstation using the individual realm login."""

import argparse
import os
import ssl
import sys
from pathlib import Path

import httpx
from cryptography.exceptions import InvalidTag
from k8s_stack_tooling.request_capture.archive import read_capture

from keycloak_users.auth import BrowserSession, json_response
from keycloak_users.profile import Profile, SafeError

CLIENT_ID = "request-capture-reader"


def reader_token(address: str, ca: str, identity: str) -> str:
    """Exchange the verified identity for the short-lived decrypt-only token."""
    with httpx.Client(verify=ssl.create_default_context(cafile=ca), trust_env=False) as http:
        response = http.post(
            f"{address}/v1/auth/{CLIENT_ID}/login", json={"jwt": identity, "role": "reader"}
        )
    auth = json_response(response, "OpenBao reader login").get("auth")
    if not isinstance(auth, dict) or auth.get("policies") != [CLIENT_ID]:
        raise SafeError("OpenBao did not issue the scoped capture reader policy.")
    token = auth.get("client_token")
    if not isinstance(token, str) or not token:
        raise SafeError("OpenBao did not issue a reader token.")
    return token


def main() -> None:
    """Authenticate in the system browser and emit only authenticated archive contents."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("archive", type=Path)
    parser.add_argument("--server", required=True, help="Trusted Keycloak HTTPS origin")
    parser.add_argument("--realm", required=True)
    parser.add_argument("--bao-port", default=8200, type=int, help="Local TLS forward to OpenBao")
    parser.add_argument("--bao-ca", required=True, type=Path, help="Trusted OpenBao public CA PEM")
    args = parser.parse_args()
    if not 1 <= args.bao_port <= 65535:
        parser.error("--bao-port must be between 1 and 65535")
    address = f"https://127.0.0.1:{args.bao_port}"
    ca = str(args.bao_ca.resolve())
    try:
        browser = BrowserSession(Profile("capture", args.server, args.realm, CLIENT_ID))
        try:
            identity = browser.browser_tokens()["id_token"]
        finally:
            browser.close()
        token = reader_token(address, ca, identity)
        # The released reader takes its CA from the environment, but its token in memory.
        os.environ["BAO_CACERT"] = ca
        os.environ["no_proxy"] = "127.0.0.1"
        plaintext = read_capture(args.archive, address=address, token=token)
    except SafeError as exc:
        parser.exit(1, f"{exc}\n")
    except (OSError, ValueError, KeyError, RuntimeError, InvalidTag, httpx.HTTPError):
        parser.exit(
            1, "Could not authenticate or decrypt; check the archive, TLS and reader access.\n"
        )
    sys.stdout.buffer.write(plaintext)
