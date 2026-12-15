"""Import one exporter password and its IP-bound public certificate on the workstation."""

from __future__ import annotations

import ipaddress
import os
import stat
from datetime import UTC, datetime
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives.serialization import Encoding

from openbao_stack_setup.catalog import monitoring_record
from openbao_stack_setup.client import OpenBaoError


def _read(directory: int, name: str) -> bytes:
    fd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=directory)
    with os.fdopen(fd, "rb") as stream:
        info = os.fstat(fd)
        if (
            not stat.S_ISREG(info.st_mode)
            or info.st_uid != os.getuid()
            or stat.S_IMODE(info.st_mode) != 0o600
            or info.st_nlink != 1
            or not 0 < info.st_size <= 16384
        ):
            raise OpenBaoError("Expected private, operator-owned 0600 monitoring files")
        return stream.read(16384)


def exporter_credentials(server: str, address: ipaddress.IPv4Address) -> dict[str, str]:
    """Read the fixed handoff directory; reject extra PEM data, including private keys."""
    try:
        monitoring_record(server)
        folder = Path.home() / ".config" / "neurwerk" / "monitoring" / server
        directory = os.open(folder, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
        try:
            info = os.fstat(directory)
            if info.st_uid != os.getuid() or stat.S_IMODE(info.st_mode) != 0o700:
                raise OpenBaoError("Expected an operator-owned 0700 monitoring directory")
            pem = _read(directory, "server.crt").replace(b"\r\n", b"\n")
            password = _read(directory, "password").decode().removesuffix("\n").removesuffix("\r")
        finally:
            os.close(directory)
        certificate = x509.load_pem_x509_certificate(pem)
        names = certificate.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
        canonical = certificate.public_bytes(Encoding.PEM)
        addresses = names.get_values_for_type(x509.IPAddress)
    except (OSError, ValueError, x509.ExtensionNotFound, x509.DuplicateExtension):
        raise OpenBaoError("Invalid monitoring files or certificate for the selected IP") from None
    now = datetime.now(UTC)
    if (
        canonical.strip() != pem.strip()
        or address not in addresses
        or not certificate.not_valid_before_utc <= now <= certificate.not_valid_after_utc
        or not password.strip()
        or not password.isprintable()
    ):
        raise OpenBaoError("Invalid monitoring files or certificate for the selected IP")
    return {
        "username": "prometheus",
        "password": password,
        "serverCertificate": canonical.decode("ascii"),
    }
