"""Tests for OpenSearch user provisioning."""

from __future__ import annotations

from unittest.mock import patch

import pytest
import requests

from k8s_stack_tooling.opensearch import upsert_opensearch_user


def _set_required_environment(monkeypatch: pytest.MonkeyPatch) -> None:
    """Set the environment required by the provisioning entry point."""
    monkeypatch.delenv("RECONCILE_LOCK_NAME", raising=False)
    values = {
        "OPENSEARCH_INTERNAL_URL": "https://opensearch:9200",
        "OPENSEARCH_ADMIN_USER": "admin",
        "OPENSEARCH_ADMIN_PASSWORD": "admin-password",
        "INGEST_USER": "studio-logs-read",
        "INGEST_ROLE": "studio_logs_read_role",
        "INGEST_PASSWORD": "eso-managed-password",
    }
    for key, value in values.items():
        monkeypatch.setenv(key, value)


def test_upserts_user_with_eso_managed_password(monkeypatch: pytest.MonkeyPatch) -> None:
    """Pass the required local Secret value directly to OpenSearch."""
    _set_required_environment(monkeypatch)
    with patch.object(upsert_opensearch_user, "_upsert_user") as upsert:
        upsert_opensearch_user.main()

    upsert.assert_called_once_with(
        "https://opensearch:9200",
        ("admin", "admin-password"),
        "studio-logs-read",
        "eso-managed-password",
        ["studio_logs_read_role"],
    )


@pytest.mark.parametrize(
    ("level", "account", "visible"),
    [
        ("INFO", "sample-reader", False),
        ("DEBUG", "sample-reader", True),
        ("DEBUG", "sample-reader\nforged-line", False),
        ("DEBUG", "https://private-host?token=private-query", False),
    ],
)
def test_failed_user_upsert_only_reports_safe_diagnostics(
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    level: str,
    account: str,
    visible: bool,
) -> None:
    _set_required_environment(monkeypatch)
    monkeypatch.setenv("INGEST_USER", account)
    monkeypatch.setenv("OPENSEARCH_INTERNAL_URL", "https://private-host?token=private-query")
    monkeypatch.setenv("PROVISIONING_LOG_LEVEL", level)
    monkeypatch.setenv("PROVISIONING_ADMIN_ONLY_LOGS_VERIFIED_AT", "2000000000")
    response = {"error": {"type": "security_exception", "reason": "private-body"}}
    with (
        patch("k8s_stack_tooling.api.http.time.time", return_value=2000000001),
        patch.object(upsert_opensearch_user, "request", return_value=(403, response)),
        pytest.raises(SystemExit, match="^1$"),
    ):
        upsert_opensearch_user.main()

    captured = capsys.readouterr()
    output = captured.out + captured.err
    assert "OpenSearch" in output and "HTTP 403" in output and "security_exception" in output
    assert ("sample-reader" in output) is visible
    for marker in (
        "forged-line",
        "private-",
        "admin-password",
        "eso-managed-password",
        "Traceback",
        "studio_logs_read_role",
    ):
        assert marker not in output


@pytest.mark.parametrize(
    ("error", "diagnostic"),
    [
        (requests.ConnectionError("https://private-host?token=private-query"), "transport_error"),
        (RuntimeError("private-error-body"), "failed unexpectedly"),
    ],
)
def test_transport_and_unexpected_failures_exit_without_exception_text(
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    error: Exception,
    diagnostic: str,
) -> None:
    _set_required_environment(monkeypatch)
    monkeypatch.setenv("PROVISIONING_LOG_LEVEL", "DEBUG")
    monkeypatch.setenv("PROVISIONING_ADMIN_ONLY_LOGS_VERIFIED_AT", "2000000000")
    with (
        patch("k8s_stack_tooling.api.http.time.time", return_value=2000000001),
        patch("k8s_stack_tooling.api.http.requests.request", side_effect=error),
        pytest.raises(SystemExit, match="^1$"),
    ):
        upsert_opensearch_user.main()

    captured = capsys.readouterr()
    output = captured.out + captured.err
    assert diagnostic in output
    assert "private-" not in output and "Traceback" not in output
    assert "admin-password" not in output and "eso-managed-password" not in output


def test_rejects_empty_ingest_password(monkeypatch: pytest.MonkeyPatch) -> None:
    """Fail before calling OpenSearch when the local Secret value is empty."""
    _set_required_environment(monkeypatch)
    monkeypatch.setenv("INGEST_PASSWORD", "")
    with (
        patch.object(upsert_opensearch_user, "_upsert_user") as upsert,
        pytest.raises(SystemExit),
    ):
        upsert_opensearch_user.main()

    upsert.assert_not_called()


def test_requires_ingest_password(monkeypatch: pytest.MonkeyPatch) -> None:
    """Require the ESO-populated environment variable."""
    _set_required_environment(monkeypatch)
    monkeypatch.delenv("INGEST_PASSWORD")
    with (
        patch.object(upsert_opensearch_user, "_upsert_user") as upsert,
        pytest.raises(SystemExit),
    ):
        upsert_opensearch_user.main()

    upsert.assert_not_called()
