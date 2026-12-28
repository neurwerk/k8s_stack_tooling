"""Extract CONNECT authority and status from an approved port-3128 packet stream."""

import argparse
import ipaddress
import os
import re
import selectors
import subprocess
import time
from datetime import datetime
from pathlib import Path

import requests

_RECEIVER = "https://request-capture.monitor-agentgateway-extproc.svc:8443/records"
_AUTHORITY = re.compile(r"([a-zA-Z0-9.-]{1,253}|\[[0-9a-fA-F:]{2,45}\]):([0-9]{1,5})")


def decode(fields: bytes, waiting: set[int]) -> dict[str, object] | None:
    """Keep only validated tunnel destinations and replies on observed TCP streams."""
    try:
        timestamp, stream, method, uri, status = fields.decode("ascii").split("\t")
        stream_id = int(stream)
        received = float(timestamp)
    except ValueError:
        return None
    record: dict[str, object] = {"stage": "connect", "stream": stream_id, "received_at": received}
    if method == "CONNECT":
        match = _AUTHORITY.fullmatch(uri)
        if match is None or not 1 <= int(match[2]) <= 65535:
            return None
        if len(waiting) >= 4096:
            return None
        waiting.add(stream_id)
        record["authority"] = uri
    elif stream_id in waiting and re.fullmatch(r"[2-5]\d\d", status):
        waiting.remove(stream_id)
        record["status"] = int(status)
    else:
        return None
    return record


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--client", required=True, type=ipaddress.IPv4Address)
    parser.add_argument("--proxy", required=True, type=ipaddress.IPv4Address)
    parser.add_argument("--expires-at", required=True, type=datetime.fromisoformat)
    parser.add_argument("--session-id", required=True)
    parser.add_argument("--tls-dir", required=True, type=Path)
    args = parser.parse_args()
    expires = args.expires_at.timestamp()
    if args.expires_at.tzinfo is None or not 0 < expires - time.time() <= 3600:
        parser.error("--expires-at must be within the next hour and include a time zone")
    if not re.fullmatch("[a-f0-9]{32}", args.session_id):
        parser.error("Invalid session identifier")
    # Read a pipe rather than starting a TShark live capture with a temporary packet file.
    command = [
        "tshark",
        "-n",
        "-l",
        "-r",
        "-",
        "-d",
        "tcp.port==3128,http",
        "-Y",
        f"(ip.src == {args.client} && ip.dst == {args.proxy} && tcp.dstport == 3128"
        ' && http.request.method == "CONNECT") || '
        f"(ip.src == {args.proxy} && ip.dst == {args.client} && tcp.srcport == 3128"
        " && http.response.code)",
        "-T",
        "fields",
        "-E",
        "occurrence=f",
    ]
    for field in (
        "frame.time_epoch",
        "tcp.stream",
        "http.request.method",
        "http.request.uri",
        "http.response.code",
    ):
        command.extend(["-e", field])
    waiting: set[int] = set()
    with (
        requests.Session() as client,
        subprocess.Popen(command, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL) as decoder,
        selectors.DefaultSelector() as selector,
    ):
        client.trust_env = False
        client.headers["X-Capture-Session"] = args.session_id
        client.cert = (str(args.tls_dir / "tls.crt"), str(args.tls_dir / "tls.key"))
        client.verify = str(args.tls_dir / "ca.crt")
        assert decoder.stdout is not None
        selector.register(decoder.stdout, selectors.EVENT_READ)
        pending = b""
        try:
            while (remaining := expires - time.time()) > 0 and selector.select(remaining):
                block = os.read(decoder.stdout.fileno(), 8192)
                if not block:
                    if decoder.wait() != 0:
                        raise RuntimeError("Tunnel decoder failed")
                    break
                *lines, pending = (pending + block).split(b"\n")
                if len(pending) > 65536:
                    raise ValueError("Tunnel decoder emitted an oversized field")
                for line in lines:
                    record = decode(line, waiting)
                    if record is None or time.time() >= expires:
                        continue
                    reply = client.post(_RECEIVER, json=record, timeout=2, allow_redirects=False)
                    if reply.status_code != 202:
                        raise RuntimeError("Capture receiver rejected tunnel metadata")
        finally:
            if decoder.poll() is None:
                decoder.kill()


if __name__ == "__main__":
    main()
