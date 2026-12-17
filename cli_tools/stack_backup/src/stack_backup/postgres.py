"""Contract with Base's manual PostgreSQL Jobs and Tooling's encrypted export."""

import hashlib
import tarfile
from pathlib import Path

from k8s_stack_tooling.postgres.backup import ARTIFACT, digest
from kubernetes import client

from stack_backup import BackupError

TARGETS = ("postgres-auth", "postgres-operations")


def job_spec(cron: client.V1CronJob, target: str) -> client.V1JobSpec:
    """Reject the old plaintext template before submitting any work."""
    spec = cron.spec.job_template.spec
    if not isinstance(spec, client.V1JobSpec):
        raise BackupError("Missing backup Job specification.")
    pod = spec.template.spec
    containers = {c.name: c for c in pod.containers}
    collector = containers.get("collect")
    deadline = spec.active_deadline_seconds
    if (
        target not in TARGETS
        or cron.metadata.namespace != f"infra-{target}"
        or cron.metadata.name != f"{target}-backup"
        or cron.spec.suspend is not True
        or not isinstance(deadline, int)
        or not 120 <= deadline <= 86400
        or [c.command for c in pod.init_containers or []] != [["postgres-backup", "stage"]]
        or set(containers) != {"dump", "collect"}
        or containers["dump"].command != ["/bin/bash", "/runtime/backup.sh"]
        or collector is None
        or collector.command != ["postgres-backup", "collect"]
        or collector.args
        != ["--server", target.removeprefix("postgres-"), "--timeout", str(deadline - 30)]
    ):
        raise BackupError("Expected the suspended, encrypted PostgreSQL backup template.")
    # Check the volume sources, not their aliases: only the collector may mount a claim.
    claims = {
        volume.name: volume.persistent_volume_claim.claim_name
        for volume in pod.volumes or []
        if volume.persistent_volume_claim is not None
    }
    mounts = [
        (container.name, mount.mount_path, mount.sub_path, claims[mount.name])
        for container in [*(pod.init_containers or []), *pod.containers]
        for mount in container.volume_mounts or []
        if mount.name in claims
    ]
    if mounts != [("collect", "/backups", "encrypted-v1", cron.metadata.name)]:
        raise BackupError("Expected isolated storage for the encrypted backup collector.")
    return spec


def archive_target(name: str) -> str:
    """Accept only collector-generated archive names, never paths or sidecars."""
    match = ARTIFACT.fullmatch(name)
    if not match or not name.endswith(".tar") or len(name) > 128:
        raise BackupError("Invalid backup archive name.")
    return f"postgres-{match[1]}"


def verify(archive: Path) -> None:
    """Check the archive layout and both checksum layers without extracting or decrypting."""
    archive_target(archive.name)
    checksum = archive.with_suffix(".tar.sha256")
    if any(p.is_symlink() or not p.is_file() for p in (archive, checksum)):
        raise BackupError("Expected a regular archive file and its .sha256 sidecar.")
    expected = f"{digest(archive)}  {archive.name}\n".encode()
    with checksum.open("rb") as source:
        if source.read(len(expected) + 1) != expected:
            raise BackupError("Archive checksum mismatch.")

    sums = b""
    with tarfile.open(archive, "r:") as package:
        for name in ("cluster.tar.gz.cms", "manifest.json.cms", "SHA256SUMS"):
            member = package.next()
            if (
                member is None
                or member.name != name
                or not member.isfile()
                or member.sparse is not None
                or member.size <= 0
            ):
                raise BackupError("Unexpected backup archive layout.")
            content = package.extractfile(member)
            if content is None:
                raise BackupError("Unreadable backup member.")
            with content:
                if name == "SHA256SUMS":
                    if content.read(len(sums) + 1) != sums:
                        raise BackupError("Encrypted file checksum mismatch.")
                else:
                    value = hashlib.sha256()
                    while chunk := content.read(1024 * 1024):
                        value.update(chunk)
                    sums += f"{value.hexdigest()}  {name}\n".encode()
        if package.next() is not None:
            raise BackupError("Unexpected extra backup member.")
