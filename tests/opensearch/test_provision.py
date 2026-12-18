"""Exercise the chart command with synthetic service and Kubernetes responses."""

import sys
from types import SimpleNamespace
from unittest.mock import patch

import pytest
from kubernetes.client.rest import ApiException

from k8s_stack_tooling.opensearch import provision, trust


@pytest.fixture
def service(monkeypatch):
    for key, value in {
        "OPENSEARCH_INTERNAL_URL": "https://private-host:9200/",
        "OPENSEARCH_ADMIN_USER": "admin",
        "OPENSEARCH_ADMIN_PASSWORD": "private-password",
        "ARCHIVE_REPO_NAME": "private-repository",
        "ARCHIVE_BUCKET": "private-bucket",
        "ARCHIVE_ENDPOINT": "private-endpoint",
        "ARCHIVE_HOT_DAYS": "3",
    }.items():
        monkeypatch.setenv(key, value)
    monkeypatch.setattr(sys, "argv", ["opensearch-provision", "archive"])
    with patch.object(provision, "request") as send:
        yield send


def test_archive_retries_only_the_conflict_and_warns_about_partial_attachment(service, capsys):
    service.side_effect = [
        (200, {}),
        (201, {}),
        (409, "private-conflict"),
        (403, "private-error"),
        (200, {}),
        (200, {"failures": True, "failed_indices": ["private-index"]}),
    ]
    provision.main()
    calls = service.call_args_list
    assert [call.kwargs["method"] for call in calls] == [
        "GET",
        "PUT",
        "PUT",
        "DELETE",
        "PUT",
        "POST",
    ]
    for call in calls:
        assert call.kwargs["verify"] == "/certs/ca.crt"
        assert call.kwargs["auth"] == ("admin", "private-password")
        assert call.kwargs["allow_redirects"] is False
    assert calls[2] == calls[4]
    states = calls[2].kwargs["body"]["policy"]["states"]
    assert states[0]["transitions"][0]["conditions"] == {"min_index_age": "3d"}
    assert states[1]["actions"][0]["snapshot"] == {
        "repository": "private-repository",
        "snapshot": "arch-{{ctx.index}}",
    }
    assert states[1]["transitions"][0]["state_name"] == "delete"
    assert calls[-1].args[0].endswith("/_plugins/_ism/add/fluent-bit-*")
    output = capsys.readouterr()
    assert "private-" not in output.out + output.err
    assert "HTTP 409" in output.out and "HTTP 403" in output.out
    assert "attachment reported failures" in output.out


@pytest.mark.parametrize(
    ("responses", "reason"),
    [
        ([403], "Repository registration"),
        ([200, 409, None], "transport_error"),
        ([200, 409, 200, 500], "HTTP 500"),
        ([200, 200, 200], "invalid_response"),
    ],
)
def test_archive_failure_stops_dependent_writes(service, capsys, responses, reason):
    service.side_effect = [(200, {}), *((code, "private-response") for code in responses)]
    with pytest.raises(SystemExit, match="^1$"):
        provision.main()
    assert service.call_count == len(responses) + 1
    output = capsys.readouterr()
    assert reason in output.out
    assert "private-" not in output.out + output.err


@pytest.mark.parametrize(
    ("operation", "attempts", "interval"), [("user", 30, 5), ("archive", 60, 10)]
)
def test_unready_service_never_starts_provisioning(
    service, monkeypatch, operation, attempts, interval
):
    monkeypatch.setattr(sys, "argv", ["opensearch-provision", operation])
    service.return_value = (401, "private-response")
    with (
        patch.object(provision.time, "sleep") as sleep,
        patch.object(provision.upsert_opensearch_user, "main") as upsert,
        pytest.raises(SystemExit, match="^1$"),
    ):
        provision.main()
    assert service.call_count == attempts
    assert all(call.args[0].endswith("/_cluster/health") for call in service.call_args_list)
    assert sleep.call_count == attempts - 1
    assert all(call.args == (interval,) for call in sleep.call_args_list)
    upsert.assert_not_called()


@pytest.fixture
def cluster(monkeypatch):
    monkeypatch.setattr(sys, "argv", ["opensearch-provision", "recover-ca"])
    with (
        patch.object(trust.config, "load_incluster_config"),
        patch.object(trust.client, "ApiClient"),
        patch.object(trust.client, "CoreV1Api") as core,
        patch.object(trust.client, "AppsV1Api") as apps,
    ):
        yield core.return_value, apps.return_value


def bundle(value: str, *, pending: bool = False) -> SimpleNamespace:
    metadata = SimpleNamespace(
        annotations={trust.PENDING: "true"} if pending else None,
        resource_version="42",
    )
    return SimpleNamespace(data={"ca.crt": value}, metadata=metadata)


def test_recovery_restarts_only_changed_consumers(cluster):
    core, apps = cluster
    core.read_namespaced_config_map.side_effect = [
        bundle("new"),
        ApiException(status=404),
        bundle("old"),
        bundle("new"),
    ]
    provision.main()
    assert core.create_namespaced_config_map.call_args.args[0] == "monitor-opensearch"
    update = core.patch_namespaced_config_map.call_args_list[1].args
    assert update[:2] == (
        "monitor-fluent-bit-shared-opensearch-ca",
        "monitor-fluent-bit",
    )
    assert update[2]["data"] == {"ca.crt": "new"}
    apps.patch_namespaced_deployment.assert_called_once()
    assert apps.patch_namespaced_deployment.call_args.args[0] == "monitor-opensearch-dashboards"
    assert apps.patch_namespaced_daemon_set.call_args.args[0] == "monitor-fluent-bit"


@pytest.mark.parametrize("failure", ["restart", "acknowledgment"])
def test_recovery_retries_unfinished_restart_without_another_rollout(cluster, failure):
    core, apps = cluster
    pending = bundle("new", pending=True)
    core.read_namespaced_config_map.side_effect = [
        bundle("new"),
        bundle("old"),  # First attempt stops at the failed write.
        bundle("new"),
        pending,
        bundle("new"),
        bundle("new"),
        *[bundle("new") for _ in range(4)],
    ]
    restart = apps.patch_namespaced_deployment
    if failure == "restart":
        restart.side_effect = [ApiException(status=503), None]
        core.patch_namespaced_config_map.side_effect = [pending, None]
    else:
        core.patch_namespaced_config_map.side_effect = [pending, ApiException(status=409), None]
    with pytest.raises(SystemExit, match="^1$"):
        provision.main()
    writes = core.patch_namespaced_config_map.call_args_list
    assert writes[0].args[2] == {
        "data": {"ca.crt": "new"},
        "metadata": {"annotations": {trust.PENDING: "true"}},
    }
    if failure == "restart":
        assert len(writes) == 1
    provision.main()
    assert restart.call_count == 2
    assert restart.call_args_list[0] == restart.call_args_list[1]
    assert writes[-1].args[2] == {
        "metadata": {"resourceVersion": "42", "annotations": {trust.PENDING: None}}
    }
    provision.main()
    assert restart.call_count == 2


@pytest.mark.parametrize("reads", [0, 1, 2])
def test_recovery_cannot_create_missing_source_or_foreign_maps(cluster, reads):
    core, apps = cluster
    status = 403 if reads == 1 else 404
    core.read_namespaced_config_map.side_effect = [bundle("same")] * reads + [
        ApiException(status=status, reason="private-marker")
    ]
    with pytest.raises(SystemExit, match="^1$"):
        provision.main()
    core.create_namespaced_config_map.assert_not_called()
    core.patch_namespaced_config_map.assert_not_called()
    assert not apps.mock_calls


def test_initial_sync_waits_for_bundle_without_restart(cluster, monkeypatch):
    monkeypatch.setattr(sys, "argv", ["opensearch-provision", "sync-ca"])
    core, apps = cluster
    core.read_namespaced_config_map.side_effect = [
        ApiException(status=404),
        bundle(""),
        bundle("new"),
        bundle("old"),
        bundle("new"),
        bundle("new"),
    ]
    with patch.object(trust.time, "sleep") as sleep:
        provision.main()
    assert sleep.call_count == 2
    core.patch_namespaced_config_map.assert_called_once()
    update = core.patch_namespaced_config_map.call_args.args[2]
    assert update["metadata"]["annotations"][trust.PENDING] == "true"
    assert not apps.mock_calls
