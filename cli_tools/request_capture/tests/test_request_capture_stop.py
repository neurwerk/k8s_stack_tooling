"""Operator-facing stop, retry and explicit discard use only synthetic session data."""

import hashlib
import json
import os
import stat
import subprocess
import sys
from contextlib import nullcontext
from ipaddress import IPv4Address
from unittest.mock import Mock

import pytest

from request_capture import collector, session

SEALED = b"synthetic sealed archive"
NAMESPACE = "monitor-agentgateway-extproc"
CONFIG = "request-capture-session"
KUBECTL = ["kubectl", "--context", "test-context", "-n", NAMESPACE]
EXEC = [*KUBECTL, "exec", "job/request-capture-123", "-c", "receiver", "--"]
JOB = [*KUBECTL, "get", "job/request-capture-123", "--ignore-not-found", "-o", "json"]
DELETE = [*KUBECTL, "delete", "--raw", f"/api/v1/namespaces/{NAMESPACE}/configmaps/{CONFIG}"]


@pytest.fixture
def config():
    return {
        "metadata": {"uid": "original", "labels": {"capture-session": "123"}},
        "immutable": True,
        "data": values(),
    }


def values(identifier=None, *, enabled=True, connect=False):
    settings = {"enabled": enabled, "expiresAt": "1970-01-01T00:02:03Z"}
    if identifier is not None:
        settings["sessionId"] = identifier
    if connect:
        settings["connectDiscovery"] = True
    return {"values.yaml": json.dumps({"ingressDebug": {"requestCapture": settings}})}


@pytest.fixture
def temporary_keys(monkeypatch):
    api = Mock()
    api.call_api.return_value = {
        "apiVersion": "meta.k8s.io/v1",
        "kind": "PartialObjectMetadataList",
        "metadata": {"resourceVersion": "23"},
        "items": None,
    }

    def client(*, context):
        assert context == "test-context"
        return nullcontext(api)

    monkeypatch.setattr(session, "job_api_client", client)
    return api.call_api


@pytest.fixture
def kubectl(monkeypatch, config):
    client = Mock(spec=subprocess)
    monkeypatch.setattr(session, "subprocess", client)

    def read(command):
        if command == [*KUBECTL, "get", "cm", CONFIG, "-o", "json"]:
            return json.dumps(config).encode()
        assert command == [*EXEC, "sha256sum", "/capture/session.sealed"]
        return hashlib.sha256(SEALED).hexdigest().encode() + b"  /capture/session.sealed\n"

    client.check_output.side_effect = read
    return client


def stop(monkeypatch, *args, action="stop"):
    monkeypatch.setattr(sys, "argv", ["capture", action, "--context", "test-context", *args])
    session.main()


def assert_original_delete(command, options):
    assert command == [*DELETE, "-f", "-"]
    assert options["check"]
    assert json.loads(options["input"]) == {
        "kind": "DeleteOptions",
        "apiVersion": "v1",
        "preconditions": {"uid": "original"},
    }


def disable(config, command):
    patch = json.loads(command[-1])
    assert [op["value"] for op in patch if op["op"] == "test"] == [
        config["metadata"]["uid"],
        config["metadata"]["labels"],
        config["data"],
    ]
    assert not config.get("immutable")
    config["data"] = patch[-2]["value"]
    settings = json.loads(config["data"]["values.yaml"])["ingressDebug"]["requestCapture"]
    assert (
        not settings["enabled"]
        and settings["sessionId"] == config["metadata"]["labels"]["capture-id"]
    )
    assert patch[-1] == {"op": "add", "path": "/immutable", "value": True}
    config["immutable"] = True


def release_status(token):
    return {
        "metadata": {"generation": 2},
        "status": {
            "lastHandledReconcileAt": token,
            "observedGeneration": 2,
            "conditions": [{"type": "Ready", "status": "True", "observedGeneration": 2}],
            "history": [{"status": "deployed", "configDigest": "disabled"}],
            "lastAttemptedConfigDigest": "disabled",
        },
    }


@pytest.mark.parametrize("stale", ["token", "generation", "ready", "digest", "failed"])
def test_stale_reconciliation_cannot_release_marker(kubectl, monkeypatch, stale):
    monkeypatch.setattr(session.time, "time_ns", lambda: 12345)
    release = release_status("12345")
    status = release["status"]
    if stale == "token":
        status["lastHandledReconcileAt"] = "earlier"
    elif stale == "generation":
        status["observedGeneration"] = 1
    elif stale == "ready":
        status["conditions"][0]["observedGeneration"] = 1
    elif stale == "digest":
        status["history"][0]["configDigest"] = "enabled"
    else:
        status["history"][0]["status"] = "failed"
    kubectl.check_output.side_effect = [json.dumps(release)]
    with pytest.raises(SystemExit, match="reconciliation"):
        session._reconcile(KUBECTL)


@pytest.mark.parametrize(
    "failure", ["metadata", "occupied", "create", "secret", "replacement", "interrupted", None]
)
def test_start_binds_two_ready_replicas_and_cleans_only_its_scope(
    kubectl, temporary_keys, monkeypatch, tmp_path, failure, capsys
):
    scope = tmp_path / "selection"
    scope.write_text('{"principal_id":"approved-subject","binding":"chat"}')
    deployment = {
        "metadata": {"annotations": {"neurwerk.com/request-capture-protocol": "2"}},
        "spec": {"replicas": 2},
    }
    release = {"spec": {"valuesFrom": [{"name": CONFIG}]}}
    created = {}
    events = []
    ids = ["a" * 36, "b" * 36]

    def read(command, **kwargs):
        if "--for=condition=Ready" in command:
            return json.dumps(release_status("12345"))
        if "helmrelease" in command:
            return json.dumps(release)
        if session._DEPLOYMENT in command:
            return json.dumps(deployment)
        if "create" in command:
            assert b"approved-subject" not in kwargs["input"]
            created.update(json.loads(kwargs["input"]))
            created["metadata"]["uid"] = "original"
            if failure == "occupied":
                created["metadata"]["labels"]["capture-id"] = "d" * 32
                raise subprocess.CalledProcessError(1, command)
            if failure == "create":
                raise KeyboardInterrupt
            return json.dumps(created)
        if CONFIG in command:
            return json.dumps(created)
        identifier = created["metadata"]["labels"]["capture-id"]
        if any(c.startswith("secret/") for c in command):
            return ""
        if "pods" in command:
            if f"capture-id={identifier}" in command:
                owner = {"kind": "Job", "name": f"request-capture-{identifier}"}
                receiver = {
                    "metadata": {"name": "receiver-pod", "ownerReferences": [owner]},
                    "status": {"phase": "Running"},
                }
                return json.dumps({"items": [receiver]})
            if events == ["secret"]:
                events.append("one")
                uids = ids[:1]
            else:
                replaced = failure == "replacement" and "arm" in events
                uids = [ids[0], "c" * 36] if replaced else ids
            return json.dumps(
                {
                    "items": [
                        {
                            "metadata": {"uid": uid, "labels": {"capture-producer": identifier}},
                            "status": {"conditions": [{"type": "Ready", "status": "True"}]},
                        }
                        for uid in uids
                    ]
                }
            )
        assert f"job/request-capture-{identifier}" in command
        return b"" if failure in ("create", "secret") else b'{"status":{}}'

    def run(command, **kwargs):
        assert "approved-subject" not in str(command)
        identifier = created["metadata"]["labels"]["capture-id"]
        if "create" in command:
            secret = json.loads(kwargs["input"])
            assert (
                secret["immutable"]
                and secret["metadata"]["ownerReferences"][0]["uid"] == "original"
            )
            assert secret["metadata"]["name"] == f"request-capture-{identifier}"
            data = secret["stringData"]["scope.json"]
            selection = json.loads(data)
            assert selection["exchange"] and selection["principal_id"] == "approved-subject"
            assert selection["session"] == identifier and selection["binding"] == "chat"
            created["fingerprint"] = hashlib.sha256(data.encode()).hexdigest()
            events.append("secret")
            return Mock(returncode=int(failure == "secret"))
        if "exec" in command:
            if command[-1] == session._STOP:
                assert f"job/request-capture-{identifier}" in command
                events.append("stop")
            elif "/capture/arm" in command[-1]:
                assert "pod/receiver-pod" in command
                assert events[-1] == "one"
                assert kwargs["input"].decode().splitlines() == [created["fingerprint"], *ids]
                events.append("arm")
            else:
                assert "/capture/ready" in command[-1]
                if failure == "interrupted":
                    raise KeyboardInterrupt
            return Mock(returncode=0)
        if "patch" in command:
            disable(created, command)
            events.append("disabled")
            return
        if "helmrelease/agentgateway-extproc" in command:
            assert created["immutable"]
            return
        if "delete" in command:
            assert_original_delete(command, kwargs)
            events.append("delete")
            return
        assert "wait" in command and "--for=delete" in command
        assert identifier in str(command) or "issuer.cert-manager.io/request-capture" in command
        assert kwargs["check"]
        events.append("verify")

    monkeypatch.setattr(session.time, "sleep", lambda _: None)
    monkeypatch.setattr(session.time, "time_ns", lambda: 12345)
    kubectl.check_output.side_effect = read
    kubectl.run.side_effect = run
    if failure == "metadata":
        temporary_keys.side_effect = PermissionError("private-api-response")
        with pytest.raises(SystemExit, match="temporary certificate key metadata") as error:
            session._start(KUBECTL, 10, None, scope, True)
        assert "private-api-response" not in str(error.value)
        assert not created and not events
    elif failure == "occupied":
        with pytest.raises(subprocess.CalledProcessError):
            session._start(KUBECTL, 10, None, scope, True)
        assert not events
    elif failure:
        with pytest.raises(
            KeyboardInterrupt if failure in ("create", "interrupted") else SystemExit
        ):
            session._start(KUBECTL, 10, None, scope, True)
        expected = {"create": ["disabled"], "secret": ["secret", "disabled"]}.get(
            failure, ["secret", "one", "arm", "disabled", "stop"]
        )
        assert events == expected + ["verify", "verify", "verify", "verify", "delete"]
    else:
        session._start(KUBECTL, 10, None, scope, True)
        assert events == ["secret", "one", "arm"]
    assert "approved-subject" not in capsys.readouterr().out


@pytest.mark.parametrize(
    "change",
    [
        "capture-id",
        "capture-connect-cluster",
        "other-cluster",
        "replacement",
        "disabled",
        "unreadable",
        "receiver-error",
        "conflict",
    ],
)
def test_failed_start_stops_original_receiver_and_collector(
    kubectl, temporary_keys, monkeypatch, tmp_path, change
):
    selection = tmp_path / "selection"
    selection.write_text('{"principal_id":"approved-subject","binding":"chat"}')
    marker = {}
    expected = {}
    events = []
    deployment = {
        "metadata": {"annotations": {"neurwerk.com/request-capture-protocol": "2"}},
        "spec": {"replicas": 2},
    }

    def read(command, **kwargs):
        if session._DEPLOYMENT in command:
            return json.dumps(deployment)
        if "helmrelease" in command:
            return json.dumps({"spec": {"valuesFrom": [{"name": CONFIG}]}})
        if "client-values" in command:
            settings = "ingressDebug: {requestCapture: {connectClusterUID: approved}}"
            return json.dumps({"data": {"values.yaml": settings}})
        if "create" in command:
            marker.update(json.loads(kwargs["input"]))
            marker["metadata"]["uid"] = "original"
            expected.update(json.loads(kwargs["input"]))
            return json.dumps(marker)
        assert CONFIG in command
        if change == "unreadable":
            raise TimeoutError
        return json.dumps(marker)

    def arm(command, scope, data, created):
        assert scope.session == marker["metadata"]["labels"]["capture-id"]
        events.append("armed")

    def start(**kwargs):
        assert kwargs["approved_cluster_uid"] == "approved"
        events.append("started")
        labels = marker["metadata"]["labels"]
        if change.startswith("capture-"):
            del labels[change]
        elif change == "other-cluster":
            labels["capture-connect-cluster"] = "other"
        elif change == "replacement":
            marker["metadata"]["uid"] = "replacement"
        elif change == "disabled":
            marker.update(immutable=True, data=session._values(labels, enabled=False))
        elif change != "unreadable":
            raise TimeoutError

    def run(command, **kwargs):
        if "create" in command:
            return Mock(returncode=0)
        assert "patch" in command and "delete" not in command
        if change == "conflict":
            marker["metadata"]["labels"].pop("capture-connect-cluster")
        if change in ("unreadable", "receiver-error"):
            raise TimeoutError
        tests = {op["path"]: op["value"] for op in json.loads(command[-1]) if op["op"] == "test"}
        assert tests["/metadata/uid"] == "original"
        assert tests["/metadata/labels"] == expected["metadata"]["labels"]
        assert tests["/data"] == expected["data"]
        assert any(
            (
                marker["metadata"]["uid"] != "original",
                marker["metadata"]["labels"] != tests["/metadata/labels"],
                marker["data"] != tests["/data"],
            )
        )
        raise subprocess.CalledProcessError(1, command)

    def close(command, identifier):
        assert identifier == expected["metadata"]["labels"]["capture-id"]
        events.append("receiver")
        if change == "receiver-error":
            raise TimeoutError

    def terminate(*, context, approved_cluster_uid, identifier):
        assert (context, approved_cluster_uid, identifier) == (
            "test-context",
            "approved",
            expected["metadata"]["labels"]["capture-id"],
        )
        events.append("collector")

    kubectl.check_output.side_effect = read
    kubectl.run.side_effect = run
    monkeypatch.setattr(session, "approved_command", Mock())
    monkeypatch.setattr(session, "_arm", arm)
    monkeypatch.setattr(session, "start_collector", start)
    monkeypatch.setattr(session, "_close_discard_gate", close)
    monkeypatch.setattr(session, "stop_collector", terminate)
    with pytest.raises((SystemExit, TimeoutError, subprocess.CalledProcessError)):
        session._start(KUBECTL, 10, IPv4Address("192.0.2.1"), selection, True)
    assert events == ["armed", "started", "receiver", "collector"]


def test_wrong_connect_cluster_fails_before_creating_a_session(kubectl, monkeypatch, tmp_path):
    selection = tmp_path / "selection"
    selection.write_text('{"principal_id":"approved-subject","binding":"chat"}')
    monkeypatch.setattr(collector, "subprocess", kubectl)
    calls = []

    def read(command, **kwargs):
        assert "get" in command
        calls.append(command)
        if session._DEPLOYMENT in command:
            return json.dumps(
                {
                    "metadata": {"annotations": {"neurwerk.com/request-capture-protocol": "2"}},
                    "spec": {"replicas": 2},
                }
            )
        if "helmrelease" in command:
            return json.dumps({"spec": {"valuesFrom": [{"name": CONFIG}]}})
        if "client-values" in command:
            values = "ingressDebug: {requestCapture: {connectClusterUID: approved}}"
            return json.dumps({"data": {"values.yaml": values}})
        assert "namespace" in command and "kube-system" in command
        return "different"

    kubectl.check_output.side_effect = read
    with pytest.raises(ValueError, match="not approved"):
        session._start(KUBECTL, 10, IPv4Address("192.0.2.1"), selection, True)
    assert "namespace" in calls[-1]
    kubectl.run.assert_not_called()


@pytest.mark.parametrize(
    "failure",
    [
        "foreign",
        "patch",
        "ack",
        "reconcile",
        "wait",
        "request",
        "issuer",
        "next-key",
        "key-owner",
        "key-denied",
        "key-page",
        "unowned",
        "other",
        "ambiguous",
        "lookup",
        "conflict",
        "scope-wait",
        None,
    ],
)
def test_discard_pending_receiver_and_verify_certificate_disposal(
    kubectl, temporary_keys, monkeypatch, config, failure
):
    identifier = "a" * 32
    config["metadata"]["labels"]["capture-id"] = identifier
    config.pop("immutable")
    config["data"] = values(identifier)
    pod = {"metadata": {"ownerReferences": [{"uid": "job"}]}, "status": {"phase": "Pending"}}
    retained = f"request-capture-ca-{identifier}"
    scope = f"request-capture-{identifier}"
    events = []
    token = ""
    certificates_gone = False

    def keys(path, method, **options):
        assert config["immutable"] and certificates_gone
        assert path == f"/api/v1/namespaces/{NAMESPACE}/secrets" and method == "GET"
        assert options["query_params"] == [
            ("labelSelector", "cert-manager.io/next-private-key=true")
        ]
        assert options["header_params"]["Accept"] == (
            "application/json;as=PartialObjectMetadataList;g=meta.k8s.io;v=v1"
        )
        if failure == "key-denied":
            raise PermissionError
        result = temporary_keys.return_value.copy()
        if failure == "key-page":
            result["metadata"] = {"resourceVersion": "23", "continue": "more"}
        certificate = f"request-capture-processor-{identifier}"
        items = [{"metadata": {"name": "request-capture-processor-" + "b" * 32 + "q7px2"}}]
        if failure == "next-key":
            items.append({"metadata": {"name": certificate + "q7px2"}})
        elif failure == "key-owner":
            items.append({"metadata": {"name": "next", "ownerReferences": [{"name": certificate}]}})
        return result | {"items": items}

    def read(command, **options):
        if "--for=condition=Ready" in command:
            assert token
            events.append("ready")
            return json.dumps(release_status(token))
        if CONFIG in command:
            return json.dumps(config)
        if f"job/request-capture-{identifier}" in command:
            assert failure == "patch" or config.get("immutable")
            return json.dumps({"metadata": {"uid": "job"}, "status": {"active": 1}})
        if "pods" in command:
            return json.dumps({"items": [pod]})
        assert "metadata.uid" in command[-1] and options["text"]
        if f"secret/{retained}" in command and "certificate" not in events:
            return ("b" * 32 if failure == "foreign" else identifier) + " cert-uid"
        if f"secret/{scope}" in command and "scope" not in events:
            assert "ownerReferences" in command[-1]
            if failure == "lookup":
                raise subprocess.CalledProcessError(1, command)
            owner = {"unowned": "", "other": "foreign", "ambiguous": "original foreign"}
            return owner.get(failure, "original") + " scope-uid"
        return ""

    def run(command, **options):
        nonlocal token, certificates_gone
        assert "exec" not in command and options["check"]
        if "patch" in command:
            if failure == "patch":
                raise KeyboardInterrupt
            disable(config, command)
            events.append("disabled")
            if failure == "ack":
                raise KeyboardInterrupt
        elif "annotate" in command:
            assert config["immutable"]
            token = command[-2].split("=")[1]
            events.append("requested")
        elif "wait" in command:
            if "helmrelease/agentgateway-extproc" in command:
                assert command[-1].endswith("=" + token)
                if failure == "reconcile":
                    raise KeyboardInterrupt
                return
            assert "ready" in events
            if failure == "wait":
                raise KeyboardInterrupt
            if any("certificates.cert-manager.io" in arg for arg in command):
                certificates_gone = True
            if "certificaterequests.cert-manager.io" in command:
                assert certificates_gone and f"capture-id={identifier}" in command
                if failure == "request":
                    raise subprocess.CalledProcessError(1, command)
            if "issuer.cert-manager.io/request-capture" in command:
                assert "issuer.cert-manager.io/request-capture-bootstrap" in command
                if failure == "issuer":
                    raise subprocess.CalledProcessError(1, command)
            if f"secret/{retained}" in command:
                events.append("verified")
            if f"secret/{scope}" in command and failure == "scope-wait":
                raise KeyboardInterrupt
        elif command[: len(DELETE)] == DELETE:
            assert_original_delete(command, options)
            assert "scope" in events
            events.append("owner")
        elif command[-3] == f"/api/v1/namespaces/{NAMESPACE}/secrets/{scope}":
            assert "verified" in events
            assert json.loads(options["input"])["preconditions"] == {"uid": "scope-uid"}
            if failure == "conflict":
                raise subprocess.CalledProcessError(1, command)
            events.append("scope")
        else:
            assert command[-3] == f"/api/v1/namespaces/{NAMESPACE}/secrets/{retained}"
            assert json.loads(options["input"])["preconditions"] == {"uid": "cert-uid"}
            events.append("certificate")

    temporary_keys.side_effect = keys
    kubectl.check_output.side_effect = read
    kubectl.run.side_effect = run
    args = ("--discard", "--session-id", identifier)
    if failure:
        error = {
            "next-key": SystemExit,
            "key-owner": SystemExit,
            "key-denied": SystemExit,
            "key-page": SystemExit,
            "request": subprocess.CalledProcessError,
            "foreign": SystemExit,
            "unowned": SystemExit,
            "other": SystemExit,
            "ambiguous": SystemExit,
            "issuer": subprocess.CalledProcessError,
            "lookup": subprocess.CalledProcessError,
            "conflict": subprocess.CalledProcessError,
        }.get(failure, KeyboardInterrupt)
        with pytest.raises(error):
            stop(monkeypatch, *args)
        assert "owner" not in events
        assert ("scope" in events) == (failure == "scope-wait")
        if failure not in ("unowned", "other", "ambiguous", "lookup", "conflict", "scope-wait"):
            assert "certificate" not in events
        failure = None
    stop(monkeypatch, *args)
    assert events.count("disabled") == 1
    assert [e for e in events if e not in ("requested", "ready")] == [
        "disabled",
        "certificate",
        "verified",
        "scope",
        "owner",
    ]
    config["metadata"]["labels"]["capture-id"] = "b" * 32
    kubectl.run.reset_mock()
    with pytest.raises(SystemExit, match="session-id"):
        stop(monkeypatch, *args)
    kubectl.run.assert_not_called()


@pytest.mark.parametrize("state", ["empty", "wrong-owner", "previously-running"])
def test_discard_skips_exec_only_for_unarmed_job(kubectl, state):
    status: dict[str, object] = {"phase": "Pending"}
    if state == "previously-running":
        status["containerStatuses"] = [
            {"state": {"waiting": {}}, "lastState": {"terminated": {}}, "restartCount": 1}
        ]
    pod = {
        "metadata": {"ownerReferences": [{"uid": "other" if state == "wrong-owner" else "job"}]},
        "status": status,
    }
    kubectl.check_output.side_effect = [
        '{"metadata":{"uid":"job"}}',
        json.dumps({"items": [] if state == "empty" else [pod]}),
    ]
    session._close_discard_gate(KUBECTL, "a" * 32)
    if state == "empty":
        kubectl.run.assert_not_called()
    else:
        assert kubectl.run.call_args.args[0][-1] == session._STOP


@pytest.mark.parametrize(
    ("label", "value", "immutable", "enabled"),
    [
        (None, "a" * 32, False, True),
        (None, "a" * 32, True, True),
        (None, None, True, False),
        (None, None, False, True),
        ("bad", "bad", False, True),
        ("a" * 32, None, False, True),
        ("a" * 32, "b" * 32, False, True),
        ("a" * 32, None, True, False),
        ("a" * 32, "b" * 32, True, False),
    ],
)
def test_unverified_session_never_reaches_receiver_or_cleanup(
    kubectl, config, label, value, immutable, enabled
):
    if label is not None:
        config["metadata"]["labels"]["capture-id"] = label
    config.update(immutable=immutable, data=values(value, enabled=enabled))
    with pytest.raises(SystemExit, match="session"):
        session._stop(KUBECTL, None, True, label)
    kubectl.check_output.assert_called_once()
    kubectl.run.assert_not_called()


@pytest.mark.parametrize("when", ["pending", "ready"])
def test_discard_cancels_concurrent_start_even_if_reconciliation_stalls(
    kubectl, config, monkeypatch, when
):
    identifier = "a" * 32
    config["metadata"]["labels"]["capture-id"] = identifier
    config.update(immutable=False, data=values(identifier))
    original = json.loads(json.dumps(config))
    scope = Mock(session=identifier, expires=123)
    owner = {"kind": "Job", "name": f"request-capture-{identifier}", "uid": "job"}
    pod = {"metadata": {"name": "receiver", "ownerReferences": [owner]}}
    running = when == "ready"
    events = []

    def read(command):
        if CONFIG in command:
            return json.dumps(config)
        if "pods" in command:
            status = {"phase": "Running" if running else "Pending"}
            return json.dumps({"items": [pod | {"status": status}]})
        assert f"job/request-capture-{identifier}" in command
        return '{"metadata":{"uid":"job"},"status":{"active":1}}'

    def run(command, **options):
        if "patch" in command:
            disable(config, command)
            events.append("disabled")
        elif "annotate" in command:
            raise TimeoutError("reconciliation")
        elif command[-1] == session._STOP:
            events.append("closed")
            if events.count("closed") > int(when == "ready"):
                raise TimeoutError("closure")
        elif command[-1] == session._ARM:
            assert running and not config["immutable"]
            events.append("arm")
        else:
            assert "/capture/ready" in command[-1]
        return Mock(returncode=0)

    def replicas(command, session_id):
        nonlocal running
        if when == "pending" or "arm" in events:
            with pytest.raises(TimeoutError, match="reconciliation"):
                session._stop(KUBECTL, None, True, identifier)
            running = True
        return ["a" * 36, "b" * 36]

    kubectl.check_output.side_effect = read
    kubectl.run.side_effect = run
    monkeypatch.setattr(session, "_replicas", replicas)
    monkeypatch.setattr(session.time, "time", lambda: 60)
    with pytest.raises(SystemExit, match="cancelled"):
        session._arm(KUBECTL, scope, b"fixture", original)
    assert events == (["disabled"] if when == "pending" else ["arm", "disabled", "closed"])
    with pytest.raises(TimeoutError, match="closure"):
        session._stop(KUBECTL, None, True, identifier)
    assert config["immutable"] and events[-1] == "closed"


@pytest.mark.skipif(os.name != "posix", reason="The receiver runs on Linux")
@pytest.mark.parametrize("discard_first", [False, True])
def test_receiver_stop_cannot_be_undone_by_an_in_flight_arm(tmp_path, discard_first):
    # Separate exec processes, paused just after the startup stop check.
    def command(script):
        return ["sh", "-ec", script.replace("/capture/", "./")]

    arm = command(session._ARM.replace("cat >", "echo waiting; cat >"))
    stop = command(session._STOP)
    with subprocess.Popen(arm, cwd=tmp_path, stdin=subprocess.PIPE, stdout=subprocess.PIPE) as p:
        assert p.stdout is not None and p.stdout.readline() == b"waiting\n"
        if discard_first:
            subprocess.run(stop, cwd=tmp_path, check=True)
        p.communicate(b"approved", timeout=5)
        assert (p.returncode != 0) == discard_first
        if not discard_first:
            subprocess.run(stop, cwd=tmp_path, check=True)
    assert (tmp_path / "stop").exists()
    assert (tmp_path / "arm").read_bytes() == (b"" if discard_first else b"approved")
    assert subprocess.run(arm, cwd=tmp_path, input=b"late").returncode


@pytest.mark.parametrize("failure", ["interrupted", "wrong-digest"])
def test_failed_transfer_retains_session_then_retry_publishes(
    kubectl, monkeypatch, tmp_path, failure
):
    output = tmp_path / "session.sealed"
    deleted = []

    def run(command, **options):
        if command[: len(DELETE)] == DELETE:
            assert_original_delete(command, options)
            assert output.read_bytes() == SEALED
            if os.name == "posix":
                assert stat.S_IMODE(output.stat().st_mode) == 0o600
            deleted.append(True)
        elif command == [*EXEC, "cat", "/capture/session.sealed"]:
            stream = options["stdout"]
            stream.write(SEALED[:4])
            stream.flush()
            assert not output.exists()
            if failure == "interrupted":
                raise subprocess.CalledProcessError(1, command)
            if failure != "wrong-digest":
                stream.write(SEALED[4:])
        else:
            assert command[: len(EXEC) + 1] == [*EXEC, "sh"]

    kubectl.run.side_effect = run
    error = subprocess.CalledProcessError if failure == "interrupted" else SystemExit
    with pytest.raises(error):
        stop(monkeypatch, "--output", str(output))
    assert list(tmp_path.iterdir()) == []
    assert not deleted

    failure = None
    stop(monkeypatch, "--output", str(output), action="end")
    assert deleted == [True]
    assert list(tmp_path.iterdir()) == [output]


@pytest.mark.parametrize("existing", [SEALED, b"unrelated file"])
def test_retry_preserves_existing_destination(kubectl, monkeypatch, tmp_path, existing):
    output = tmp_path / "archive"
    output.write_bytes(existing)
    inode = output.stat().st_ino
    deleted = []

    def run(command, **options):
        if command == [*EXEC, "cat", "/capture/session.sealed"]:
            options["stdout"].write(SEALED)
        elif command[: len(DELETE)] == DELETE:
            assert_original_delete(command, options)
            deleted.append(True)
        else:
            assert command[: len(EXEC) + 1] == [*EXEC, "sh"]

    kubectl.run.side_effect = run
    if existing == SEALED:
        stop(monkeypatch, "--output", str(output))
        assert deleted == [True]
    else:
        with pytest.raises(SystemExit, match="different contents"):
            stop(monkeypatch, "--output", str(output))
        assert not deleted
    assert output.stat().st_ino == inode
    assert output.read_bytes() == existing


@pytest.mark.parametrize("args", [[], ["--discard", "--output", "archive"]])
def test_cli_requires_exactly_one_stop_choice(kubectl, monkeypatch, args):
    with pytest.raises(SystemExit) as exc:
        stop(monkeypatch, *args)
    assert exc.value.code == 2
    assert not kubectl.mock_calls


@pytest.mark.parametrize("condition", [None, "Failed", "Complete"])
def test_discard_missing_or_terminal_job(kubectl, monkeypatch, config, condition):
    job = {"status": {"conditions": [{"type": condition, "status": "True"}]}}
    kubectl.check_output.side_effect = [json.dumps(config), json.dumps(job) if condition else ""]
    stop(monkeypatch, "--discard")
    assert kubectl.check_output.call_args.args == (JOB,)
    kubectl.run.assert_called_once()
    assert_original_delete(kubectl.run.call_args.args[0], kubectl.run.call_args.kwargs)


@pytest.mark.parametrize(
    ("failure", "expected_events"),
    [
        ("lookup", ["collector"]),
        ("gate", ["gate", "collector"]),
        ("collector", ["gate", "collector"]),
        ("replacement", ["gate", "collector", "delete"]),
        (None, ["gate", "collector", "delete"]),
    ],
)
def test_discard_live_job_closes_gate_before_cleanup(
    kubectl, monkeypatch, config, failure, expected_events, capsys
):
    config["metadata"]["labels"]["capture-connect-cluster"] = "cluster"
    config["data"] = values(connect=True)
    job = subprocess.CalledProcessError(1, JOB) if failure == "lookup" else b'{"status":{}}'
    kubectl.check_output.side_effect = [json.dumps(config), job]
    events = []

    def run(command, **options):
        if command == [*EXEC, "touch", "/capture/stop"]:
            events.append("gate")
            assert options["check"]
            if failure == "gate":
                raise subprocess.CalledProcessError(1, command)
            return
        assert_original_delete(command, options)
        events.append("delete")
        if failure == "replacement":
            raise subprocess.CalledProcessError(1, command, stderr=b"Conflict")

    def stop_collector(*, context, approved_cluster_uid, identifier):
        assert (context, approved_cluster_uid, identifier) == ("test-context", "cluster", "123")
        events.append("collector")
        if failure == "collector":
            raise TimeoutError("collector still running")

    kubectl.run.side_effect = run
    monkeypatch.setattr(session, "stop_collector", stop_collector)
    if failure:
        with pytest.raises((subprocess.CalledProcessError, TimeoutError)):
            stop(monkeypatch, "--discard")
        assert "Session removed" not in capsys.readouterr().out
    else:
        stop(monkeypatch, "--discard")
        assert "Session removed" in capsys.readouterr().out
    assert events == expected_events
