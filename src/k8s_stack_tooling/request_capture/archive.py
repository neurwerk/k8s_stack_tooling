"""Write a sealed capture with a fresh Transit data key; read it on the operator's host."""

import argparse
import base64
import json
import math
import os
import sys
import tempfile
from collections.abc import Iterable
from pathlib import Path
from urllib.parse import urlsplit

import requests
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

_MAGIC = b"neurwerk-request-capture-v1\n"
_KEY = "request-capture"
ARCHIVE_LIMIT = 64 * 1024 * 1024
RECORD_LIMIT = 4 * 1024 * 1024
_HEADER_LIMIT = 4096


def decode_object(raw: str | bytes | bytearray) -> dict:
    """Reject ambiguous records, request bodies and JSON-encoded function arguments."""

    def unique(pairs: list[tuple[str, object]]) -> dict[str, object]:
        result = dict(pairs)
        if len(result) != len(pairs):
            raise ValueError
        return result

    def finite(number: str) -> float:
        value = float(number)
        if not math.isfinite(value):
            raise ValueError
        return value

    value = json.loads(
        raw if isinstance(raw, str) else raw.decode("utf-8"),
        object_pairs_hook=unique,
        parse_constant=finite,
        parse_float=finite,
    )
    if not isinstance(value, dict):
        raise ValueError
    return value


def _transit(address: str, token: str, action: str, payload: dict) -> dict:
    url = urlsplit(address)
    if url.scheme != "https" or not url.hostname or url.username or url.query or url.fragment:
        raise ValueError("A trusted HTTPS OpenBao address is required")
    response = requests.post(
        f"{address.rstrip('/')}/v1/transit/{action}/{_KEY}",
        headers={"X-Vault-Token": token},
        json=payload,
        timeout=(5, 15),
        allow_redirects=False,
        verify=os.environ.get("BAO_CACERT") or True,
    )
    if response.status_code != 200:
        raise RuntimeError(f"OpenBao request failed (HTTP {response.status_code})")
    return response.json()["data"]


def write_capture(path: Path, records: Iterable[bytes], *, address: str, token: str) -> None:
    """Consume already-masked records in order, publishing only a complete encrypted file."""
    data = _transit(address, token, "datakey/plaintext", {"bits": 256})
    key = base64.b64decode(data["plaintext"], validate=True)
    wrapped = data["ciphertext"].encode("ascii")
    if len(key) != 32 or not 0 < len(wrapped) < _HEADER_LIMIT or b"\n" in wrapped:
        raise ValueError("Invalid Transit data key")
    nonce = os.urandom(12)
    header = _MAGIC + wrapped + b"\n" + nonce
    encryptor = Cipher(algorithms.AES(key), modes.GCM(nonce)).encryptor()
    encryptor.authenticate_additional_data(header)
    with tempfile.NamedTemporaryFile(dir=path.parent) as output:
        output.write(header)
        size = 0
        for record in records:
            size += len(record)
            if size > ARCHIVE_LIMIT:
                raise ValueError("Capture session exceeds file size limit")
            output.write(encryptor.update(record))
        output.write(encryptor.finalize() + encryptor.tag)
        output.flush()
        os.fsync(output.fileno())
        os.link(output.name, path)


def read_capture(path: Path, *, address: str, token: str) -> bytes:
    """Authenticate the complete file before releasing any decrypted data."""
    with path.open("rb") as source:
        if source.read(len(_MAGIC)) != _MAGIC:
            raise ValueError("Unknown capture file format")
        wrapped = source.readline(_HEADER_LIMIT)
        if not wrapped.endswith(b"\n"):
            raise ValueError("Invalid wrapped-key header")
        nonce = source.read(12)
        ciphertext = source.read(ARCHIVE_LIMIT + 17)
    if len(nonce) != 12 or not 16 <= len(ciphertext) <= ARCHIVE_LIMIT + 16:
        raise ValueError("Invalid encrypted capture length")
    data = _transit(address, token, "decrypt", {"ciphertext": wrapped[:-1].decode("ascii")})
    key = base64.b64decode(data["plaintext"], validate=True)
    return AESGCM(key).decrypt(nonce, ciphertext, _MAGIC + wrapped + nonce)


def main() -> None:
    parser = argparse.ArgumentParser(description="Decrypt a sealed gateway request capture locally")
    parser.add_argument("file", type=Path)
    args = parser.parse_args()
    body = read_capture(args.file, address=os.environ["BAO_ADDR"], token=os.environ["BAO_TOKEN"])
    sys.stdout.buffer.write(body)
