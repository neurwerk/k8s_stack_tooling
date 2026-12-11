"""Operator-facing stop, retry and explicit discard use only synthetic session data."""

import base64
import hashlib
import json
import stat
import subprocess
import sys
import time
from unittest.mock import Mock

import pytest

from k8s_stack_tooling.request_capture import archive, receiver, session

SEALED = b"synthetic sealed archive"
NAMESPACE = "monitor-agentgateway-extproc"
CONFIG = "request-capture-session"
KUBECTL = ["kubectl", "--context", "test-context", "-n", NAMESPACE]
EXEC = [*KUBECTL, "exec", "job/request-capture-123", "-c", "receiver", "--"]
JOB = [*KUBECTL, "get", "job/request-capture-123", "--ignore-not-found", "-o", "json"]
DELETE = [*KUBECTL, "delete", "--raw", f"/api/v1/namespaces/{NAMESPACE}/configmaps/{CONFIG}"]


@pytest.fixture
def config():
    return {"metadata": {"uid": "original", "labels": {"capture-session": "123"}}}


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
        ("lookup", []),
        ("gate", ["gate"]),
        ("collector", ["gate", "collector"]),
        ("replacement", ["gate", "collector", "delete"]),
        (None, ["gate", "collector", "delete"]),
    ],
)
def test_discard_live_job_closes_gate_before_cleanup(
    kubectl, monkeypatch, config, failure, expected_events, capsys
):
    config["metadata"]["labels"]["capture-connect-cluster"] = "cluster"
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

    def stop_collector(*, context, approved_cluster_uid, expires):
        assert (context, approved_cluster_uid, expires) == ("test-context", "cluster", 123)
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


def test_early_stop_seals_accepted_record_and_terminal_marker(monkeypatch, tmp_path):
    # Exercise archive authentication without a socket or an OpenBao request.
    key = base64.b64encode(bytes(range(32))).decode()
    monkeypatch.setattr(archive, "_transit", lambda *args: {"plaintext": key, "ciphertext": "test"})
    marker = tmp_path / "stop"
    output = tmp_path / "archive"
    server = object.__new__(receiver.CaptureServer)
    server.expires = time.time() + 3600
    record = b'{"stage":"processor-input","synthetic":true}\n'

    def accept_one():
        assert not marker.exists()
        server.record = record
        marker.touch()

    monkeypatch.setattr(server, "handle_request", accept_one)
    archive.write_capture(output, server.records(marker), address="unused", token="unused")
    plaintext = archive.read_capture(output, address="unused", token="unused")
    assert plaintext == record + b'{"stage":"session","end":"stopped"}\n'
