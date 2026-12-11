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

from k8s_stack_tooling.request_capture.archive import write_capture

_RECORD_LIMIT = 4 * 1024 * 1024


class CaptureServer(HTTPServer):
    """Single writer; TLS authentication uses the session's dedicated producer CA."""

    def __init__(self, address: tuple[str, int], tls: ssl.SSLContext, expires: float):
        self.tls = tls
        self.expires = expires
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
                yield b'{"stage":"session","end":"stopped"}\n'
                return
            self.timeout = min(remaining, 1)
            self.handle_request()
            if self.record is not None:
                record, self.record = self.record, None
                size += len(record)
                yield record
                # Leave room for a maximum-sized record and a terminal marker.
                if size > 64 * 1024 * 1024 - _RECORD_LIMIT - 128:
                    yield b'{"stage":"session","end":"size-limit"}\n'
                    return
        yield b'{"stage":"session","end":"expired"}\n'


class CaptureHandler(BaseHTTPRequestHandler):
    server: CaptureServer

    def log_message(self, format: str, *args: object) -> None:
        pass

    def accepting(self) -> bool:
        marker = self.server.stop_file
        return time.time() < self.server.expires and not (marker and marker.exists())

    def do_HEAD(self) -> None:
        if self.path != f"/sessions/{int(self.server.expires)}":
            self.send_error(404)
            return
        self.send_response(204 if self.accepting() else 410)
        self.end_headers()

    def do_POST(self) -> None:
        if self.path != "/records" or self.headers.get("Transfer-Encoding"):
            self.send_error(400)
            return
        sizes = self.headers.get_all("Content-Length", [])
        if len(sizes) != 1 or not sizes[0].isascii() or not sizes[0].isdecimal():
            self.send_error(400)
            return
        if len(sizes[0]) > 8 or not 0 < (size := int(sizes[0])) <= _RECORD_LIMIT:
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
            record = json.loads(data)
        except (ValueError, RecursionError):
            self.send_error(400)
            return
        if (
            not isinstance(record, dict)
            or record.get("stage") not in ("connect", "processor-input", "forwarded")
            or b"\n" in data
            or b"\r" in data
        ):
            self.send_error(400)
            return
        if not self.accepting():
            self.send_error(410)
            return
        cert = self.connection.getpeercert()
        names = [v for group in cert.get("subject", ()) for k, v in group if k == "commonName"]
        if names == ["request-capture-connect"]:
            if (
                record["stage"] != "connect"
                or self.headers.get_all("X-Capture-Session") != [str(int(self.server.expires))]
                or set(record)
                - {"stage", "stream", "received_at", "authority", "status", "event", "synthetic"}
            ):
                self.send_error(403)
                return
        elif names != ["request-capture-processor"] or record["stage"] == "connect":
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
    with CaptureServer((args.listen, args.port), tls, args.expires_at.timestamp()) as server:
        write_capture(
            args.output,
            server.records(args.stop_file),
            address=os.environ["BAO_ADDR"],
            token=os.environ["BAO_TOKEN"],
        )
