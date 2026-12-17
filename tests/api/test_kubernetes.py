"""Tests for Kubernetes reconciliation locks."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta
from types import SimpleNamespace
from unittest.mock import Mock, patch

import pytest

from k8s_stack_tooling.api import kubernetes


def _lease(holder=None, renewed=None):
    return SimpleNamespace(
        spec=SimpleNamespace(
            holder_identity=holder,
            renew_time=renewed,
            acquire_time=renewed,
            lease_duration_seconds=60,
        )
    )


def test_reconciliation_lock_acquires_and_releases(monkeypatch) -> None:
    monkeypatch.setenv("RECONCILE_LOCK_NAME", "lock")
    monkeypatch.setenv("POD_NAMESPACE", "source")
    monkeypatch.setenv("POD_NAME", "job-1")
    client = Mock()
    client.read_namespaced_lease.side_effect = [_lease(), _lease("job-1")]
    operation = Mock()
    with (
        patch.object(kubernetes.kubernetes.config, "load_incluster_config"),
        patch.object(kubernetes.kubernetes.client, "CoordinationV1Api", return_value=client),
    ):
        kubernetes.run_with_reconciliation_lock(operation)
    operation.assert_called_once()
    assert client.replace_namespaced_lease.call_count == 2


def test_reconciliation_lock_skips_live_holder(monkeypatch) -> None:
    monkeypatch.setenv("RECONCILE_LOCK_NAME", "lock")
    monkeypatch.setenv("POD_NAMESPACE", "source")
    monkeypatch.setenv("POD_NAME", "job-2")
    client = Mock()
    client.read_namespaced_lease.return_value = _lease("job-1", datetime.now(UTC))
    operation = Mock()
    with (
        patch.object(kubernetes.kubernetes.config, "load_incluster_config"),
        patch.object(kubernetes.kubernetes.client, "CoordinationV1Api", return_value=client),
    ):
        kubernetes.run_with_reconciliation_lock(operation)
    operation.assert_not_called()


def test_reconciliation_lock_takes_over_expired_holder(monkeypatch) -> None:
    monkeypatch.setenv("RECONCILE_LOCK_NAME", "lock")
    monkeypatch.setenv("POD_NAMESPACE", "source")
    monkeypatch.setenv("POD_NAME", "job-2")
    expired = datetime.now(UTC) - timedelta(minutes=2)
    client = Mock()
    client.read_namespaced_lease.side_effect = [_lease("job-1", expired), _lease("job-2")]
    operation = Mock()
    with (
        patch.object(kubernetes.kubernetes.config, "load_incluster_config"),
        patch.object(kubernetes.kubernetes.client, "CoordinationV1Api", return_value=client),
    ):
        kubernetes.run_with_reconciliation_lock(operation)
    operation.assert_called_once()


def test_reconciliation_lock_fails_hook_after_wait(monkeypatch) -> None:
    monkeypatch.setenv("RECONCILE_LOCK_NAME", "lock")
    monkeypatch.setenv("POD_NAMESPACE", "source")
    monkeypatch.setenv("POD_NAME", "hook")
    monkeypatch.setenv("RECONCILE_LOCK_FAIL_IF_UNAVAILABLE", "true")
    client = Mock()
    client.read_namespaced_lease.return_value = _lease("other", datetime.now(UTC))
    with (
        patch.object(kubernetes.kubernetes.config, "load_incluster_config"),
        patch.object(kubernetes.kubernetes.client, "CoordinationV1Api", return_value=client),
        pytest.raises(SystemExit),
    ):
        kubernetes.run_with_reconciliation_lock(Mock())
