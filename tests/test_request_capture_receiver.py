"""Check receiver shutdown with synthetic records."""

import base64
import time

from k8s_stack_tooling.request_capture import archive, receiver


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
