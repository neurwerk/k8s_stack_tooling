"""Check receiver shutdown with synthetic records."""

import base64
import json
import time
from email.message import Message
from io import BytesIO
from unittest.mock import Mock
from uuid import uuid4

import pytest

from k8s_stack_tooling.request_capture import archive, receiver
from k8s_stack_tooling.request_capture.scope import Producers, Scope


@pytest.fixture
def producers(tmp_path):
    scope = Scope(
        session="a" * 32,
        nonce="b" * 64,
        principal_id="employee",
        binding="chat",
        exchange=True,
        expires=int(time.time()) + 600,
        connect=True,
    )
    path = tmp_path / "scope.json"
    path.write_text(scope.model_dump_json())
    return Producers(path, scope.session, scope.expires, tmp_path)


def headers(producers, uid, count=0, interruptions=0):
    fields = Message()
    fields["X-Capture-Session"] = producers.fingerprint
    fields["X-Capture-Producer"] = uid
    fields["X-Capture-Sequence"] = str(count)
    fields["X-Capture-Interruptions"] = str(interruptions)
    return fields


def arm(producers):
    first, second = str(uuid4()), str(uuid4())
    marker = producers.directory / "arm"
    marker.write_text("\n".join([producers.fingerprint, first, second]))
    assert producers.check(headers(producers, first), heartbeat=True) == 409
    assert not producers.live() and not producers.ready.exists()
    assert producers.check(headers(producers, second), heartbeat=True) == 204
    assert producers.check(headers(producers, first), heartbeat=True) == 204
    assert producers.ready.exists()
    return first, second


def test_only_two_armed_replicas_can_submit_under_the_same_live_scope(producers):
    assert producers.check(headers(producers, str(uuid4())), heartbeat=True) == 202
    first, second = arm(producers)
    stale = headers(producers, first)
    stale.replace_header("X-Capture-Session", "d" * 64)
    duplicate = headers(producers, first)
    duplicate["X-Capture-Producer"] = second
    for fields in [Message(), stale, duplicate]:
        assert producers.check(fields, heartbeat=True) == 403
        assert producers.check(fields, heartbeat=False) == 403
    row = {
        "stage": "processor-input",
        "producer": 0,
        "sequence": 1,
        "binding": "chat",
        "transport": "websocket",
        "outcome": "withheld-or-interrupted",
        "body_state": "gap",
    }
    for bad in [{"binding": "other"}, {"producer": 1}, {"body": {}}, {"sequence": True}]:
        assert not producers.record(first, row | bad)
    assert producers.record(first, row)
    assert not producers.record(first, row)
    pending = headers(producers, first)
    assert producers.check(pending, heartbeat=False) == 403
    pending["X-Capture-Lease"] = producers.lease
    assert producers.check(pending, heartbeat=False) == 204
    producers.seen[second] -= 10
    assert not producers.record(first, row | {"sequence": 2})
    assert not producers.ready.exists()
    assert producers.check(headers(producers, first, 2), heartbeat=True) == 409
    assert producers.check(headers(producers, second), heartbeat=True) == 204
    assert producers.check(headers(producers, first, 2), heartbeat=True) == 204
    assert producers.check(pending, heartbeat=False) == 403
    pending.replace_header("X-Capture-Lease", producers.lease)
    assert producers.check(pending, heartbeat=False) == 204
    assert producers.check(headers(producers, first, 1), heartbeat=True) == 403
    assert producers.interruptions == 1
    assert producers.check(headers(producers, str(uuid4())), heartbeat=True) == 403
    assert not producers.live() and not producers.ready.exists()
    for pod in (first, second):
        assert (
            producers.check(headers(producers, pod, 2 if pod == first else 0), heartbeat=True)
            != 204
        )
    server = object.__new__(receiver.CaptureServer)
    server.producers = producers
    end = json.loads(server.end("stopped"))
    assert end["gaps"] == [1, 0] and end["lease_interruptions"] == 2 and end["replicas_changed"]


def test_short_lease_interruptions_survive_recovery_and_sealing(producers, tmp_path, monkeypatch):
    key = base64.b64encode(bytes(range(32))).decode()
    monkeypatch.setattr(archive, "_transit", lambda *args: {"plaintext": key, "ciphertext": "test"})
    first, second = arm(producers)
    server = object.__new__(receiver.CaptureServer)
    server.expires = producers.scope.expires
    server.producers = producers
    marker = tmp_path / "stop"
    output = tmp_path / "archive"
    row = {
        "stage": "processor-input",
        "producer": 0,
        "binding": "chat",
        "body_state": "masked",
        "transport": "sse",
        "outcome": "processed",
        "events": [],
    }

    def accept():
        number = len(producers.received.get(first, ())) + 1
        if number == 2:
            for _ in range(2):
                assert producers.check(headers(producers, first, 1, 1), heartbeat=True) == 204
            assert producers.check(headers(producers, second), heartbeat=True) == 204
            assert producers.check(headers(producers, first, 1), heartbeat=True) == 403
        item = row | {"sequence": number, "body": {"input": str(number)}}
        assert producers.record(first, item)
        server.record = json.dumps(item).encode() + b"\n"
        if number == 2:
            marker.touch()

    monkeypatch.setattr(server, "handle_request", accept)
    archive.write_capture(output, server.records(marker), address="unused", token="unused")
    plaintext = archive.read_capture(output, address="unused", token="unused")
    before, after, end = map(json.loads, plaintext.splitlines())
    assert [before["sequence"], after["sequence"]] == [1, 2]
    assert end["gaps"] == [0, 0] and end["lease_interruptions"] == 1


def test_connect_mtls_role_cannot_be_reused_by_same_expiry_replacement(producers):
    handler = object.__new__(receiver.CaptureHandler)
    handler.server = object.__new__(receiver.CaptureServer)
    handler.server.producers = producers
    handler.headers = Message()
    handler.connection = Mock()
    handler.connection.getpeercert.return_value = {
        "subject": ((("commonName", "request-capture-connect"),),)
    }
    for identifier in (str(producers.scope.expires), "0" * 32, producers.scope.session):
        del handler.headers["X-Capture-Session"]
        handler.headers["X-Capture-Session"] = identifier
        assert (handler.role() == "connect") == (identifier == producers.scope.session)


@pytest.mark.parametrize("role", ["connect", "processor"])
def test_post_rejects_another_producer_roles_record(role, producers):
    first, _ = arm(producers)
    handler = object.__new__(receiver.CaptureHandler)
    handler.server = object.__new__(receiver.CaptureServer)
    handler.server.producers = producers
    handler.server.expires = producers.scope.expires
    handler.server.stop_file = handler.server.record = None
    handler.path = "/records"
    handler.connection = Mock()
    handler.connection.getpeercert.return_value = {
        "subject": ((("commonName", "request-capture-" + role),),)
    }
    if role == "connect":
        handler.headers = Message()
        handler.headers["X-Capture-Session"] = producers.scope.session
        record = {
            "stage": "processor-input",
            "binding": "chat",
            "producer": 0,
            "sequence": 1,
            "transport": "sse",
            "outcome": "processed",
            "body_state": "gap",
        }
    else:
        handler.headers = headers(producers, first)
        handler.headers["X-Capture-Lease"] = producers.lease
        record = {"stage": "connect", "status": 200}
    data = json.dumps(record).encode()
    handler.headers["Content-Length"] = str(len(data))
    handler.rfile = BytesIO(data)
    handler.send_error = Mock()
    handler.do_POST()
    handler.send_error.assert_called_once_with(403)
    assert handler.rfile.tell() == len(data) and handler.server.record is None


def test_expired_and_full_sessions_close_with_a_bounded_terminal_marker(producers, monkeypatch):
    arm(producers)
    server = object.__new__(receiver.CaptureServer)
    server.producers = producers
    server.expires = time.time() - 1
    (expired,) = server.records()
    assert json.loads(expired)["end"] == "expired" and not producers.ready.exists()
    server.expires = producers.scope.expires
    monkeypatch.setattr(receiver, "ARCHIVE_LIMIT", 1024)
    monkeypatch.setattr(receiver, "RECORD_LIMIT", 512)
    server.record = b" " * 480 + b"\n"
    monkeypatch.setattr(server, "handle_request", lambda: None)
    record, terminal = server.records()
    assert len(record) + len(terminal) <= receiver.ARCHIVE_LIMIT
    assert json.loads(terminal)["end"] == "size-limit"


def test_early_stop_seals_accepted_record_and_terminal_marker(monkeypatch, tmp_path, producers):
    # Exercise archive authentication without a socket or an OpenBao request.
    key = base64.b64encode(bytes(range(32))).decode()
    monkeypatch.setattr(archive, "_transit", lambda *args: {"plaintext": key, "ciphertext": "test"})
    marker = tmp_path / "stop"
    output = tmp_path / "archive"
    server = object.__new__(receiver.CaptureServer)
    server.expires = producers.scope.expires
    server.producers = producers
    first, second = arm(producers)
    row = {
        "stage": "processor-input",
        "producer": 1,
        "sequence": 2,
        "binding": "chat",
        "body_state": "masked",
        "body": {"input": "fixture"},
        "transport": "websocket",
        "outcome": "processed",
        "events": [{"stage": "provider", "data": {"id": "<ref:1>"}}],
    }
    record = json.dumps(row).encode() + b"\n"

    def accept_one():
        assert not marker.exists()
        assert producers.record(second, row)
        assert producers.check(headers(producers, first, 1), heartbeat=True) == 204
        server.record = record
        marker.touch()

    monkeypatch.setattr(server, "handle_request", accept_one)
    archive.write_capture(output, server.records(marker), address="unused", token="unused")
    plaintext = archive.read_capture(output, address="unused", token="unused")
    received, end = map(json.loads, plaintext.splitlines())
    assert received == row
    assert end == {
        "stage": "session",
        "end": "stopped",
        "gaps": [1, 1],
        "tail": "unconfirmed",
        "lease_interruptions": 0,
        "replicas_changed": False,
    }
    assert b"fixture" not in output.read_bytes()
