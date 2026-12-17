"""Kubernetes Lease helpers for reconciliation jobs."""

from __future__ import annotations

import os
import time
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from datetime import UTC, datetime, timedelta

import kubernetes.client
import kubernetes.config

from k8s_stack_tooling.api.http import log


def _lease_expired(lease: kubernetes.client.V1Lease, now: datetime) -> bool:
    """Return whether a Kubernetes Lease is unheld or expired."""
    spec = lease.spec
    if not spec.holder_identity:
        return True
    renewed = spec.renew_time or spec.acquire_time
    if renewed is None:
        return True
    if renewed.tzinfo is None:
        renewed = renewed.replace(tzinfo=UTC)
    duration = spec.lease_duration_seconds or 60
    return renewed + timedelta(seconds=duration) <= now


def _try_acquire_lease(
    client: kubernetes.client.CoordinationV1Api,
    namespace: str,
    name: str,
    holder: str,
) -> bool:
    """Atomically acquire an existing Lease when it is free or expired."""
    lease = client.read_namespaced_lease(name, namespace)
    now = datetime.now(UTC)
    if lease.spec.holder_identity not in {None, holder} and not _lease_expired(lease, now):
        return False
    lease.spec.holder_identity = holder
    lease.spec.acquire_time = now
    lease.spec.renew_time = now
    lease.spec.lease_duration_seconds = max(
        900, int(os.environ.get("RECONCILE_LOCK_DURATION_SECONDS", "900"))
    )
    try:
        client.replace_namespaced_lease(name, namespace, lease)
    except kubernetes.client.exceptions.ApiException as exc:
        if exc.status == 409:
            return False
        raise
    return True


@contextmanager
def reconciliation_lock() -> Iterator[bool]:
    """Acquire the configured Lease for one reconciliation operation."""
    name = os.environ.get("RECONCILE_LOCK_NAME", "")
    if not name:
        yield True
        return
    namespace = os.environ.get("RECONCILE_LOCK_NAMESPACE", os.environ.get("POD_NAMESPACE", ""))
    holder = os.environ.get("POD_NAME", "")
    if not namespace or not holder:
        log("ERROR: Lease locking requires RECONCILE_LOCK_NAMESPACE/POD_NAMESPACE and POD_NAME.")
        raise SystemExit(1)
    wait_seconds = max(0.0, float(os.environ.get("RECONCILE_LOCK_WAIT_SECONDS", "0")))
    deadline = time.monotonic() + wait_seconds
    kubernetes.config.load_incluster_config()
    client = kubernetes.client.CoordinationV1Api()
    acquired = False
    while True:
        try:
            acquired = _try_acquire_lease(client, namespace, name, holder)
        except kubernetes.client.exceptions.ApiException as exc:
            log(f"ERROR: Could not acquire Lease {namespace}/{name}: HTTP {exc.status}")
            raise SystemExit(1) from exc
        if acquired or time.monotonic() >= deadline:
            break
        time.sleep(min(2.0, max(0.0, deadline - time.monotonic())))
    if not acquired:
        if os.environ.get("RECONCILE_LOCK_FAIL_IF_UNAVAILABLE", "false").lower() == "true":
            log(f"ERROR: Lease {namespace}/{name} remained held after the lock wait.")
            raise SystemExit(1)
        log(f"Lease {namespace}/{name} is held; skipping this periodic reconciliation.")
        yield False
        return
    try:
        yield True
    finally:
        _release_lease(client, namespace, name, holder)


def _release_lease(
    client: kubernetes.client.CoordinationV1Api,
    namespace: str,
    name: str,
    holder: str,
) -> None:
    """Release a Lease when it is still held by this process."""
    try:
        lease = client.read_namespaced_lease(name, namespace)
        if lease.spec.holder_identity != holder:
            return
        lease.spec.holder_identity = None
        lease.spec.renew_time = datetime.now(UTC)
        client.replace_namespaced_lease(name, namespace, lease)
    except kubernetes.client.exceptions.ApiException as exc:
        log(f"WARNING: Could not release Lease {namespace}/{name}: HTTP {exc.status}")


def run_with_reconciliation_lock(operation: Callable[[], None]) -> None:
    """Run an operation only while holding its configured reconciliation Lease."""
    with reconciliation_lock() as acquired:
        if acquired:
            operation()
