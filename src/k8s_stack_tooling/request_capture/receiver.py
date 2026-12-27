"""Receive diagnostic records from mutually authenticated capture producers."""

import argparse
import json
import os
import ssl
import time
from collections.abc import Iterator
from contextlib import suppress
from datetime import datetime
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from socket import SHUT_RDWR, socket
from threading import Timer

from k8s_stack_tooling.request_capture.archive import (
    ARCHIVE_LIMIT,
    RECORD_LIMIT,
    decode_object,
    write_capture,
)
from k8s_stack_tooling.request_capture.scope import Producers


class CaptureServer(HTTPServer):
    """Single writer; TLS authentication uses the session's dedicated producer CA."""

    def __init__(self, address: tuple[str, int], tls: ssl.SSLContext, producers: Producers):
        self.tls = tls
        self.producers = producers
        self.expires = float(producers.scope.expires)
        self.stop_file: Path | None = None
        self.record: bytes | None = None
        super().__init__(address, CaptureHandler)

    def get_request(self) -> tuple[socket, tuple]:
        conn, peer = super().get_request()
        try:
            conn.settimeout(min(2, max(0.001, self.expires - time.time())))
            return self.tls.wrap_socket(conn, server_side=True), peer
        except OSError:
            conn.close()
            raise

    def finish_request(self, request: object, client_address: tuple) -> None:
        if not isinstance(request, socket):
            raise TypeError("Expected a TLS connection")

        def end_connection() -> None:
            with suppress(OSError):
                request.shutdown(SHUT_RDWR)

        timer = Timer(min(5, max(0, self.expires - time.time())), end_connection)
        timer.start()
        try:
            super().finish_request(request, client_address)
        finally:
            timer.cancel()

    def handle_error(self, request: object, client_address: tuple) -> None:
        # A malformed diagnostic must not print request details to pod logs.
        pass

    def records(self, stop_file: Path | None = None) -> Iterator[bytes]:
        self.stop_file = stop_file
        size = 0
        while (remaining := self.expires - time.time()) > 0:
            if stop_file is not None and stop_file.exists():
                yield self.end("stopped")
                return
            self.producers.live()
            self.timeout = min(remaining, 1)
            self.handle_request()
            if self.record is not None:
                record, self.record = self.record, None
                size += len(record)
                yield record
                # Leave room for a maximum-sized record and a terminal marker.
                if size > ARCHIVE_LIMIT - RECORD_LIMIT - 256:
                    yield self.end("size-limit")
                    return
        yield self.end("expired")

    def end(self, reason: str) -> bytes:
        # A producer may disconnect before its last heartbeat. Never claim lossless delivery.
        self.producers.ready.unlink(missing_ok=True)
        marker = {
            "stage": "session",
            "end": reason,
            "gaps": self.producers.losses(),
            "lease_interruptions": self.producers.interruptions,
            "replicas_changed": self.producers.replicas_changed,
            "tail": "unconfirmed",
        }
        return json.dumps(marker, separators=(",", ":")).encode() + b"\n"


class CaptureHandler(BaseHTTPRequestHandler):
    server: CaptureServer

    def log_message(self, format: str, *args: object) -> None:
        pass

    def accepting(self) -> bool:
        marker = self.server.stop_file
        return time.time() < self.server.expires and not (marker and marker.exists())

    def role(self) -> str:
        cert = self.connection.getpeercert()
        names = [v for group in cert.get("subject", ()) for k, v in group if k == "commonName"]
        scope = self.server.producers.scope
        if names == ["request-capture-processor"]:
            return "processor"
        if (
            scope.connect
            and names == ["request-capture-connect"]
            and self.headers.get_all("X-Capture-Session") == [scope.session]
        ):
            return "connect"
        return ""

    def do_HEAD(self) -> None:
        if self.path != f"/sessions/{int(self.server.expires)}":
            self.send_error(404)
            return
        producers = self.server.producers
        role = self.role()
        if not self.accepting():
            self.send_error(410)
            return
        if role == "processor":
            status = producers.check(self.headers, heartbeat=True)
            self.send_response(status)
            if status == 204:
                self.send_header("X-Capture-Lease", producers.lease)
                self.send_header(
                    "X-Capture-Replica",
                    str(producers.pods.index(self.headers["X-Capture-Producer"])),
                )
        else:
            self.send_response(204 if role == "connect" and producers.live() else 403)
        self.end_headers()

    def do_POST(self) -> None:
        if self.path != "/records" or self.headers.get("Transfer-Encoding"):
            self.send_error(400)
            return
        role = self.role()
        producers = self.server.producers
        if (
            not self.accepting()
            or not role
            or not producers.live()
            or (role == "processor" and producers.check(self.headers, heartbeat=False) != 204)
        ):
            self.send_error(403)
            return
        sizes = self.headers.get_all("Content-Length", [])
        if len(sizes) != 1 or not sizes[0].isascii() or not sizes[0].isdecimal():
            self.send_error(400)
            return
        if len(sizes[0]) > 8 or not 0 < (size := int(sizes[0])) <= RECORD_LIMIT:
            self.send_error(413)
            return
        data = bytearray()
        while len(data) < size:
            remaining = self.server.expires - time.time()
            if remaining <= 0:
                self.send_error(410)
                return
            self.connection.settimeout(min(2, remaining))
            chunk = self.rfile.read1(min(65536, size - len(data)))
            if not chunk:
                self.send_error(400)
                return
            data.extend(chunk)
        try:
            record = decode_object(data)
        except (ValueError, RecursionError):
            self.send_error(400)
            return
        if b"\n" in data or b"\r" in data:
            self.send_error(400)
            return
        if not self.accepting() or not producers.live():
            self.send_error(410)
            return
        if role == "connect":
            if record.get("stage") != "connect" or set(record) - {
                "stage",
                "stream",
                "received_at",
                "authority",
                "status",
                "event",
                "synthetic",
            }:
                self.send_error(403)
                return
        elif not producers.record(self.headers["X-Capture-Producer"], record):
            self.send_error(403)
            return
        self.server.record = bytes(data) + b"\n"
        self.send_response(202)
        self.end_headers()


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", required=True, type=Path)
    parser.add_argument("--stop-file", type=Path)
    parser.add_argument("--expires-at", required=True, type=datetime.fromisoformat)
    parser.add_argument("--scope", type=Path, required=True)
    parser.add_argument("--session-id", required=True)
    parser.add_argument("--cert", required=True)
    parser.add_argument("--key", required=True)
    parser.add_argument("--producer-ca", required=True)
    parser.add_argument("--listen", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=8443)
    args = parser.parse_args()
    if args.expires_at.tzinfo is None or args.expires_at.timestamp() <= time.time():
        parser.error("--expires-at must be a future instant with a time zone")
    if args.output.exists():
        parser.error("output already exists")
    tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    tls.load_cert_chain(args.cert, args.key)
    tls.load_verify_locations(cafile=args.producer_ca)
    tls.verify_mode = ssl.CERT_REQUIRED
    try:
        producers = Producers(
            args.scope, args.session_id, args.expires_at.timestamp(), args.output.parent
        )
    except (OSError, ValueError, RecursionError):
        parser.error("Invalid or missing capture scope")
    with CaptureServer((args.listen, args.port), tls, producers) as server:
        write_capture(
            args.output,
            server.records(args.stop_file),
            address=os.environ["BAO_ADDR"],
            token=os.environ["BAO_TOKEN"],
        )
