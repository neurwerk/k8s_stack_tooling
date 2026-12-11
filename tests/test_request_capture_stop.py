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
DELETE = [*KUBECTL, "delete", "--raw", f"/api/v1/namespaces/{NAMESPACE}/configmaps/{CONFIG}"]


@pytest.fixture
def kubectl(monkeypatch):
    client = Mock(spec=subprocess)
    monkeypatch.setattr(session, "subprocess", client)
    config = {"metadata": {"uid": "original", "labels": {"capture-session": "123"}}}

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


@pytest.mark.parametrize("replacement", [False, True])
def test_discard_skips_receiver_and_only_removes_original(kubectl, monkeypatch, replacement):
    current_uid = "replacement" if replacement else "original"

    def delete(command, **options):
        nonlocal current_uid
        assert_original_delete(command, options)
        if json.loads(options["input"])["preconditions"]["uid"] != current_uid:
            raise subprocess.CalledProcessError(1, command, stderr=b"Conflict")
        current_uid = None

    kubectl.run.side_effect = delete
    if replacement:
        with pytest.raises(subprocess.CalledProcessError):
            stop(monkeypatch, "--discard")
        assert current_uid == "replacement"
    else:
        stop(monkeypatch, "--discard")
        assert current_uid is None
    kubectl.check_output.assert_called_once_with([*KUBECTL, "get", "cm", CONFIG, "-o", "json"])
    kubectl.run.assert_called_once()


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
