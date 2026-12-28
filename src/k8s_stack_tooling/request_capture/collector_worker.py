"""In-pod CONNECT worker, passed verbatim to Python in the digest-pinned collector image."""

import os
import re
import resource
import selectors
import signal
import struct
import subprocess
import sys
import time
from contextlib import ExitStack, suppress
from datetime import UTC, datetime
from ipaddress import IPv4Address
from pathlib import Path

import requests


def _kill_group(process: subprocess.Popen) -> None:
    with suppress(ProcessLookupError):
        os.killpg(process.pid, signal.SIGKILL)
    process.wait()


def collect(source: str, destination: str, epoch: str, session: str, decoder: str) -> None:
    client, proxy, expires = IPv4Address(source), IPv4Address(destination), int(epoch)
    remaining = expires - time.time()
    if not 0 < remaining <= 3600 or not re.fullmatch("[a-f0-9]{32}", session):
        raise ValueError("Invalid session")
    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
    deadline = time.monotonic() + remaining
    tls = Path("/var/run/request-capture/tls")
    ready = Path(f"/dev/shm/connect-ready-{session}")
    armed = Path(f"/dev/shm/connect-arm-{session}")
    stopped = Path(f"/dev/shm/connect-stop-{session}")
    url = f"https://request-capture.monitor-agentgateway-extproc.svc:8443/sessions/{expires}"
    args = [
        sys.executable,
        "-I",
        "-c",
        decoder,
        "--client",
        str(client),
        "--proxy",
        str(proxy),
        "--expires-at",
        datetime.fromtimestamp(expires, UTC).isoformat(),
        "--session-id",
        session,
        "--tls-dir",
        str(tls),
    ]

    def stop(signum: int, frame: object) -> None:
        raise SystemExit(1 if signum == signal.SIGALRM and time.monotonic() < deadline else 0)

    def check_session(connection: requests.Session) -> None:
        if stopped.exists() or time.monotonic() >= deadline or time.time() >= expires:
            raise SystemExit(0)
        # Also bound DNS resolution, which a socket timeout alone does not cover.
        signal.setitimer(signal.ITIMER_REAL, max(0.001, min(3, deadline - time.monotonic())))
        with connection.head(url, timeout=2, allow_redirects=False) as response:
            if response.status_code != 204:
                raise RuntimeError("Session unavailable")
        signal.setitimer(signal.ITIMER_REAL, max(0.001, deadline - time.monotonic()))

    with ExitStack() as stack:
        for sig in (signal.SIGTERM, signal.SIGALRM):
            stack.callback(signal.signal, sig, signal.signal(sig, stop))
        stack.callback(signal.setitimer, signal.ITIMER_REAL, 0)
        signal.setitimer(signal.ITIMER_REAL, remaining)
        stack.callback(ready.unlink, missing_ok=True)
        stack.callback(armed.unlink, missing_ok=True)
        stack.callback(stopped.unlink, missing_ok=True)
        # A delayed pull after a failed start must not open a packet socket.
        arm_deadline = time.monotonic() + 15
        while not armed.exists():
            if stopped.exists() or time.monotonic() >= arm_deadline:
                return
            time.sleep(0.25)
        connection = stack.enter_context(requests.Session())
        connection.trust_env = False
        connection.headers["X-Capture-Session"] = session
        connection.verify = str(tls / "ca.crt")
        connection.cert = (str(tls / "tls.crt"), str(tls / "tls.key"))
        startup_deadline = min(deadline, time.monotonic() + 85)
        while not all((tls / key).is_file() for key in ("ca.crt", "tls.crt", "tls.key")):
            if stopped.exists():
                return
            if time.monotonic() >= startup_deadline:
                raise TimeoutError("CONNECT identity was not delivered")
            time.sleep(0.5)
        check_session(connection)
        # Header-only synthetic pcap verifies the installed interpreter and tshark command.
        subprocess.run(
            args,
            input=struct.pack("<IHHIIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1),
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            check=True,
            timeout=5,
        )
        capture_filter = (
            f"ip and ((src host {client} and dst host {proxy} and tcp dst port 3128)"
            f" or (src host {proxy} and dst host {client} and tcp src port 3128))"
        )
        check_session(connection)
        packets = subprocess.Popen(
            ["tcpdump", "-p", "-i", "eth0", "-U", "-w", "-", capture_filter],
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            env={**os.environ, "LC_ALL": "C"},
            start_new_session=True,
        )
        stack.callback(_kill_group, packets)
        assert packets.stdout is not None and packets.stderr is not None
        stack.enter_context(packets.stderr)
        with packets.stdout:
            producer = subprocess.Popen(
                args,
                stdin=packets.stdout,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                start_new_session=True,
            )
        stack.callback(_kill_group, producer)
        # Confirm tcpdump actually opened the filtered interface; PID existence isn't enough.
        with selectors.DefaultSelector() as selector:
            selector.register(packets.stderr, selectors.EVENT_READ)
            startup = b""
            while b"listening on eth0," not in startup:
                if time.monotonic() >= startup_deadline:
                    raise TimeoutError("Capture did not start")
                check_session(connection)
                if not selector.select(1):
                    continue
                block = os.read(packets.stderr.fileno(), 2048)
                if not block or len(startup) > 4096:
                    raise RuntimeError("Capture startup failed")
                startup += block
        while True:
            if packets.poll() is not None or producer.poll() is not None:
                raise RuntimeError("Capture pipeline exited")
            check_session(connection)
            if not ready.exists():
                signal.setitimer(
                    signal.ITIMER_REAL, max(0.001, min(3, deadline - time.monotonic()))
                )
                with connection.post(
                    url.split("/sessions/")[0] + "/records",
                    json={"stage": "connect", "synthetic": True, "event": "ready"},
                    timeout=2,
                    allow_redirects=False,
                ) as reply:
                    if reply.status_code != 202:
                        raise RuntimeError("Receiver refused CONNECT readiness record")
                signal.setitimer(signal.ITIMER_REAL, max(0.001, deadline - time.monotonic()))
                ready.touch(mode=0o600)
            time.sleep(1)


if __name__ == "__main__":
    try:
        collect(*sys.argv[1:])
    except Exception:
        raise SystemExit("CONNECT collector unavailable") from None
