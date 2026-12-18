"""Shared HTTP helpers for init scripts.

Uses the ``requests`` library instead of Python stdlib ``urllib``.
"""

from __future__ import annotations

import os
import re
import time
from collections.abc import Callable
from functools import wraps
from typing import Any, Never

import requests

_ERROR_CODES = {
    "access_denied",
    "illegal_argument_exception",
    "invalid_client",
    "invalid_grant",
    "invalid_request",
    "invalid_scope",
    "security_exception",
    "server_error",
    "temporarily_unavailable",
    "unauthorized_client",
    "validation_exception",
}


def log(msg: str, prefix: str | None = None) -> None:
    """Keep the known Job labels without echoing arbitrary configuration."""
    if not prefix:
        prefix = os.environ.get("KC_LOG_PREFIX")
        if prefix not in {
            "keycloak-agentgateway-oidc",
            "keycloak-api-key-bridge-oidc",
            "keycloak-studio-oidc",
        }:
            prefix = "init"
    print(f"[{prefix}] {msg}")


def provisioning_command(main: Callable[[], None]) -> Callable[[], None]:
    """Guard both installed console scripts and direct module execution."""

    @wraps(main)
    def run() -> None:
        try:
            main()
        except Exception:
            # Exception messages and tracebacks can include inputs, URLs and response bodies.
            log("ERROR: Provisioning failed unexpectedly. Check Job inputs and service health.")
            raise SystemExit(1) from None

    return run


def debug_identifiers(
    *,
    account: str | None = None,
    group: str | None = None,
    client: str | None = None,
    role: str | None = None,
) -> None:
    """Only for failures, after an admin checked every log destination for this Job."""
    if os.environ.get("PROVISIONING_LOG_LEVEL") != "DEBUG":
        return
    verified = os.environ.get("PROVISIONING_ADMIN_ONLY_LOGS_VERIFIED_AT", "")
    if not re.fullmatch(r"[0-9]{10}", verified) or not 0 <= time.time() - int(verified) < 900:
        return
    fields = {"account": account, "group": group, "client": client, "role": role}
    details = [
        f"{key}={value}"
        for key, value in fields.items()
        if isinstance(value, str)
        and re.fullmatch(r"[\w./@+:-]{1,128}", value)
        and "://" not in value
    ]
    if details:
        log("DEBUG: " + " ".join(details))


def http_error(status: int | None, data: object = None) -> str:
    """Return a status and a known code, never arbitrary server text."""
    if status is None:
        return "no response, transport_error"
    code = data.get("error") if isinstance(data, dict) else None
    if isinstance(code, dict):
        code = code.get("type")
    if not isinstance(code, str) or code not in _ERROR_CODES:
        code = {
            401: "unauthorized",
            403: "forbidden",
            404: "not_found",
            409: "conflict",
            429: "rate_limited",
            503: "unavailable",
        }.get(status, "invalid_response" if status < 400 else "request_failed")
    return f"HTTP {status}, {code}"


def fail_request(
    operation: str,
    status: int | None,
    data: object,
    *,
    account: str | None = None,
    group: str | None = None,
    client: str | None = None,
    role: str | None = None,
) -> Never:
    log(f"ERROR: {operation} failed ({http_error(status, data)}).")
    debug_identifiers(account=account, group=group, client=client, role=role)
    raise SystemExit(1)


def request(
    url: str,
    method: str = "GET",
    headers: dict[str, str] | None = None,
    body: Any | None = None,
    verify: str | bool | None = None,
    form_data: bool = False,
    timeout: float = 30,
    auth: tuple[str, str] | None = None,
    allow_redirects: bool = True,
) -> tuple[int | None, Any]:
    """Make an HTTP request and return ``(status_code, parsed_body)``.

    Parameters
    ----------
    url:
        Full request URL.
    method:
        HTTP method (``GET``, ``POST``, ``PUT``, ``PATCH``, ``DELETE``, …).
    headers:
        Optional HTTP headers.
    body:
        Request body.  By default sent as ``application/json``.  Set
        *form_data* to ``True`` to send as ``application/x-www-form-urlencoded``.
    verify:
        Passed through to ``requests.request(verify=…)``.
    form_data:
        If ``True``, *body* is sent as URL-encoded form data
        instead of JSON.
    timeout:
        Maximum request duration in seconds.
    auth:
        Optional HTTP Basic authentication.
    allow_redirects:
        Set to false for operations bound to one service endpoint.

    Returns
    -------
    A ``(status_code, parsed_json)`` tuple.  ``status_code`` is ``None``
    when the request could not be made at all.
    """
    kwargs: dict[str, Any] = {"headers": headers or {}}
    if not allow_redirects:
        kwargs["allow_redirects"] = False
    if auth is not None:
        kwargs["auth"] = auth
    if verify is not None:
        kwargs["verify"] = verify
    if body is not None:
        if form_data:
            kwargs["data"] = body
        else:
            kwargs["json"] = body
    try:
        resp = requests.request(method, url, timeout=timeout, **kwargs)
        parsed: Any = None
        try:
            parsed = resp.json() if resp.text else None
        except ValueError:
            parsed = resp.text
        return (resp.status_code, parsed)
    except requests.exceptions.RequestException:
        return (None, None)


def wait_for_service(
    url: str,
    *,
    timeout: int = 300,
    interval: int = 5,
    prefix: str | None = None,
) -> None:
    """Poll *url* every *interval* seconds until it returns 200.

    Raises ``SystemExit(1)`` if *timeout* is reached.
    """
    log("Waiting for service readiness …", prefix=prefix)
    deadline = time.monotonic() + timeout
    attempt = 0
    while True:
        attempt += 1
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            break
        try:
            status, data = request(url, timeout=min(30, remaining))
            if status == 200:
                log("Service is ready.", prefix=prefix)
                return
        except Exception:
            status, data = None, None
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            break
        log(
            f"  Not ready (attempt {attempt}, {http_error(status, data)}) — "
            f"sleeping up to {interval}s …",
            prefix=prefix,
        )
        time.sleep(min(interval, remaining))
    log(f"ERROR: Service did not become ready after {timeout} seconds. Aborting.", prefix=prefix)
    raise SystemExit(1)
