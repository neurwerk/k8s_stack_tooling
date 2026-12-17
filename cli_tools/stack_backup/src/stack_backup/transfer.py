"""Copy a completed backup over a temporary Kubernetes loopback forward."""

import http.client
import os
import re
import selectors
import shutil
import subprocess
import tempfile
from collections.abc import Generator
from contextlib import contextmanager
from pathlib import Path

from stack_backup import BackupError, postgres

LOOPBACK = "127.0.0.1"


@contextmanager
def forward(kubectl: str, context: str, target: str) -> Generator[int, None, None]:
    """Let kubectl allocate the port; never expose the downloader on another interface."""
    command = [
        kubectl,
        f"--context={context}",
        f"--namespace=infra-{target}",
        "port-forward",
        f"--address={LOOPBACK}",
        f"deployment/{target}-backup-download",
        ":8080",
    ]
    with subprocess.Popen(  # noqa: S603 - resolved kubectl and fixed arguments
        command, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL
    ) as process:
        try:
            if process.stdout is None:
                raise BackupError("Missing port-forward output.")
            with selectors.DefaultSelector() as selector:
                selector.register(process.stdout, selectors.EVENT_READ)
                if not selector.select(timeout=30):
                    raise BackupError("Timed out starting the backup port-forward.")
                line = process.stdout.readline(128)
            match = re.fullmatch(rb"Forwarding from 127\.0\.0\.1:(\d+) -> 8080\n", line)
            if not match:
                raise BackupError("Could not establish the backup port-forward.")
            yield int(match[1])
        finally:
            process.kill()


def fetch(port: int, path: Path) -> None:
    """Stream a single file directly, without redirects or ambient proxy credentials."""
    connection = http.client.HTTPConnection(LOOPBACK, port, timeout=30)
    try:
        connection.request("GET", f"/{path.name}")
        with connection.getresponse() as response:
            size = response.length
            if response.status != 200 or size is None or size <= 0:
                raise BackupError("Backup file unavailable or missing its length.")
            if path.suffix == ".sha256" and size > 256:
                raise BackupError("Invalid backup checksum length.")
            with path.open("xb") as output:
                path.chmod(0o600)
                shutil.copyfileobj(response, output, length=1024 * 1024)
                if output.tell() != size:
                    raise BackupError("Interrupted backup transfer.")
    finally:
        connection.close()


def download(kubectl: str, context: str, name: str, output: Path) -> None:
    """Keep incomplete copies private and never replace an existing verified file."""
    target = postgres.archive_target(name)
    archive = output / name
    checksum = output / f"{name}.sha256"
    if os.path.lexists(archive) or os.path.lexists(checksum):
        raise BackupError("Backup destination already exists.")
    with tempfile.TemporaryDirectory(dir=output, prefix=".backup-") as directory:
        staged = Path(directory) / name
        sidecar = Path(directory) / checksum.name
        with forward(kubectl, context, target) as port:
            fetch(port, sidecar)
            fetch(port, staged)
        postgres.verify(staged)
        checksum.hardlink_to(sidecar)
        try:
            archive.hardlink_to(staged)
        except BaseException:
            checksum.unlink()
            raise
