"""Run one OpenSearch chart hook with bounded waits and redacted failures."""

from __future__ import annotations

import argparse
import os
import re
import time
from dataclasses import dataclass, field
from urllib.parse import urlsplit

from k8s_stack_tooling.api.http import (
    fail_request,
    http_error,
    log,
    provisioning_command,
    request,
)
from k8s_stack_tooling.opensearch import trust, upsert_opensearch_user


@dataclass(frozen=True)
class OpenSearch:
    url: str
    auth: tuple[str, str] = field(repr=False)

    @classmethod
    def configured(cls) -> OpenSearch:
        url = os.environ["OPENSEARCH_INTERNAL_URL"].rstrip("/")
        endpoint = urlsplit(url)
        if (
            endpoint.scheme != "https"
            or not endpoint.hostname
            or endpoint.username is not None
            or endpoint.query
            or endpoint.fragment
        ):
            raise ValueError("Invalid OpenSearch endpoint")
        return cls(
            url, (os.environ["OPENSEARCH_ADMIN_USER"], os.environ["OPENSEARCH_ADMIN_PASSWORD"])
        )

    def send(
        self, method: str, path: str, body: object = None, *, timeout: int = 30
    ) -> tuple[int | None, object]:
        return request(
            self.url + path,
            method=method,
            auth=self.auth,
            body=body,
            verify="/certs/ca.crt",
            timeout=timeout,
            allow_redirects=False,
        )

    def wait(self, attempts: int, interval: int) -> None:
        for attempt in range(1, attempts + 1):
            status, data = self.send("GET", "/_cluster/health", timeout=10)
            if status is not None and 200 <= status < 300:
                log(f"OpenSearch ready (HTTP {status}).")
                return
            if attempt == attempts:
                fail_request("OpenSearch readiness", status, data)
            log(f"Waiting for OpenSearch ({attempt}/{attempts}, {http_error(status, data)}).")
            time.sleep(interval)


def _policy(repository: str, days: str) -> dict[str, object]:
    age = {"min_index_age": f"{days}d"}
    snapshot = {
        "retry": {"count": 3, "backoff": "exponential", "delay": "1m"},
        "snapshot": {"repository": repository, "snapshot": "arch-{{ctx.index}}"},
    }
    return {
        "policy": {
            "description": f"Snapshot and delete fluent-bit indices after {days} days",
            "default_state": "hot",
            "states": [
                {
                    "name": "hot",
                    "actions": [],
                    "transitions": [{"state_name": "snapshot", "conditions": age}],
                },
                {
                    "name": "snapshot",
                    "actions": [snapshot],
                    "transitions": [{"state_name": "delete", "conditions": age}],
                },
                {"name": "delete", "actions": [{"delete": {}}], "transitions": []},
            ],
            "ism_template": {"index_patterns": ["fluent-bit-*"], "priority": 100},
        }
    }


def archive(service: OpenSearch) -> None:
    repository = os.environ["ARCHIVE_REPO_NAME"]
    days = os.environ["ARCHIVE_HOT_DAYS"]
    if not re.fullmatch(r"[a-zA-Z0-9_-][a-zA-Z0-9_.-]*", repository) or not re.fullmatch(
        r"[0-9]+", days
    ):
        raise ValueError("Invalid archive repository or retention")
    settings = {
        "bucket": os.environ["ARCHIVE_BUCKET"],
        "region": "us-east-1",
        "endpoint": os.environ["ARCHIVE_ENDPOINT"],
        "protocol": "http",
        "path_style_access": "true",
        "server_side_encryption_type": "bucket_default",
        "max_snapshot_bytes_per_sec": "40mb",
        "max_restore_bytes_per_sec": "40mb",
    }
    service.wait(attempts=60, interval=10)
    status, data = service.send(
        "PUT", f"/_snapshot/{repository}", {"type": "s3", "settings": settings}
    )
    if status not in (200, 201):
        fail_request("Repository registration", status, data)

    path = "/_plugins/_ism/policies/fluent-bit-archive"
    policy = _policy(repository, days)
    status, data = service.send("PUT", path, policy)
    if status == 409:
        log("Replacing existing ISM policy (HTTP 409).")
        status, data = service.send("DELETE", path)
        if status is None:
            fail_request("Policy deletion", status, data)
        if status not in (200, 201):
            log(f"WARNING: Policy deletion failed ({http_error(status, data)}).")
        status, data = service.send("PUT", path, policy)
    if status not in (200, 201):
        fail_request("Policy creation", status, data)

    status, data = service.send(
        "POST", "/_plugins/_ism/add/fluent-bit-*", {"policy_id": "fluent-bit-archive"}, timeout=60
    )
    if status not in (200, 201) or not isinstance(data, dict):
        fail_request("Policy attachment", status, data)
    if data.get("failures") is True:
        log(f"WARNING: ISM policy attachment reported failures (HTTP {status}).")
    else:
        log(f"ISM policy attachment completed (HTTP {status}).")


@provisioning_command
def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("operation", choices=("user", "archive", "sync-ca", "recover-ca"))
    operation = parser.parse_args().operation
    if operation in ("sync-ca", "recover-ca"):
        trust.sync(recover=operation == "recover-ca")
    elif operation == "archive":
        archive(OpenSearch.configured())
    else:
        OpenSearch.configured().wait(attempts=30, interval=5)
        upsert_opensearch_user.main()
