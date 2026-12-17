"""Protect manual submission, archive integrity and previous operator copies."""

import os
import subprocess
import tarfile
from contextlib import nullcontext
from unittest.mock import Mock

import pytest
from k8s_stack_tooling.postgres import backup
from kubernetes import client

from stack_backup import BackupError, postgres, transfer
from stack_backup import main as cli

ARCHIVE = "postgres-auth-2026-01-01T10-00-00Z-0123456789ab.tar"


@pytest.fixture
def cluster(monkeypatch):
    batch = Mock()
    cron = batch.read_namespaced_cron_job.return_value
    cron.metadata.name = "postgres-auth-backup"
    cron.metadata.namespace = "infra-postgres-auth"
    cron.spec.suspend = True
    pod = client.V1PodSpec(
        volumes=[
            client.V1Volume(
                name="output",
                persistent_volume_claim=client.V1PersistentVolumeClaimVolumeSource(
                    claim_name=cron.metadata.name
                ),
            )
        ],
        init_containers=[client.V1Container(name="stage", command=["postgres-backup", "stage"])],
        containers=[
            client.V1Container(name="dump", command=["/bin/bash", "/runtime/backup.sh"]),
            client.V1Container(
                name="collect",
                command=["postgres-backup", "collect"],
                args=["--server", "auth", "--timeout", "3570"],
                volume_mounts=[
                    client.V1VolumeMount(
                        name="output", mount_path="/backups", sub_path="encrypted-v1"
                    )
                ],
            ),
        ],
    )
    cron.spec.job_template.spec = client.V1JobSpec(
        template=client.V1PodTemplateSpec(spec=pod), active_deadline_seconds=3600
    )
    batch.create_namespaced_job.return_value.metadata.uid = "submitted"
    monkeypatch.setattr(cli, "job_api_client", lambda **kw: nullcontext())
    monkeypatch.setattr(client, "BatchV1Api", lambda api: batch)
    monkeypatch.setattr(client, "CoreV1Api", Mock())
    return batch


def test_legacy_template_never_submitted(cluster):
    pod = cluster.read_namespaced_cron_job.return_value.spec.job_template.spec.template.spec
    pod.init_containers = None
    pod.containers = [client.V1Container(name="dump", command=["/bin/sh", "-ec"])]
    with pytest.raises(BackupError, match="encrypted"):
        cli.create("test", "postgres-auth")
    cluster.create_namespaced_job.assert_not_called()


def test_dump_cannot_mount_retained_storage(cluster):
    pod = cluster.read_namespaced_cron_job.return_value.spec.job_template.spec.template.spec
    dump = pod.containers[0]
    dump.volume_mounts = [client.V1VolumeMount(name="output", mount_path="/runtime")]
    with pytest.raises(BackupError, match="isolated storage"):
        cli.create("test", "postgres-auth")
    cluster.create_namespaced_job.assert_not_called()


@pytest.mark.parametrize("outcome", ["complete", "uncertain", "other-server"])
def test_only_download_confirmed_archive_for_submitted_job(cluster, monkeypatch, tmp_path, outcome):
    wait = Mock(return_value="uncertain" if outcome == "uncertain" else "complete")
    name = ARCHIVE.replace("auth", "operations") if outcome == "other-server" else ARCHIVE
    summary = Mock(
        side_effect=lambda core, **kw: Mock(
            summary=kw["summarize"](f"Completed encrypted archive: {name}\n")
        )
    )
    download = Mock()
    monkeypatch.setattr(cli, "wait_for_job", wait)
    monkeypatch.setattr(cli, "read_job_summary", summary)
    monkeypatch.setattr(cli, "download", download)
    monkeypatch.setattr(cli.shutil, "which", lambda tool: "/mock/kubectl")
    result = cli.main(["create", "postgres-auth", "--context", "test", "--output", str(tmp_path)])
    cluster.create_namespaced_job.assert_called_once()
    assert wait.call_args.kwargs["uid"] == "submitted"
    if outcome == "uncertain":
        summary.assert_not_called()
    else:
        assert summary.call_args.kwargs["uid"] == "submitted"
    if outcome == "complete":
        assert result == 0
        download.assert_called_once_with("/mock/kubectl", "test", ARCHIVE, tmp_path)
    else:
        assert result == 1
        download.assert_not_called()


def test_verify_real_collector_and_detect_resealed_corruption(tmp_path, monkeypatch):
    cert = tmp_path / "cert.pem"
    subprocess.run(
        [
            "openssl",
            "req",
            "-x509",
            "-newkey",
            "rsa:3072",
            "-nodes",
            "-keyout",
            os.devnull,
            "-out",
            str(cert),
            "-subj",
            "/CN=synthetic",
            "-days",
            "1",
        ],
        capture_output=True,
        check=True,
    )
    # Supply synthetic bytes in place of the pipe, using the released collector and format.
    monkeypatch.setattr(os, "mkfifo", lambda path, mode: path.write_bytes(b"synthetic stream"))
    (tmp_path / "status").write_text("0")
    (tmp_path / "manifest.json").write_text('{"databases":["postgres"],"globalsIncluded":true}')
    (tmp_path / "databases-after.json").write_text('["postgres"]')
    archive = backup.collect(tmp_path, tmp_path, cert, "operations", 10)
    checksum = archive.with_suffix(".tar.sha256")
    assert cli.main(["verify", str(archive)]) == 0

    with tarfile.open(archive) as package:
        offset = package.getmember("manifest.json.cms").offset_data
    with archive.open("r+b") as output:
        output.seek(offset)
        original = output.read(1)
        output.seek(offset)
        output.write(bytes([original[0] ^ 1]))
    with pytest.raises(BackupError, match="Archive checksum"):
        postgres.verify(archive)
    checksum.write_text(f"{backup.digest(archive)}  {archive.name}\n")
    with pytest.raises(BackupError, match="Encrypted file checksum"):
        postgres.verify(archive)

    with archive.open("r+b") as output:
        output.seek(offset)
        output.write(original)
    with tarfile.open(archive, "a") as package:
        package.addfile(tarfile.TarInfo("SHA256SUMS"))
    checksum.write_text(f"{backup.digest(archive)}  {archive.name}\n")
    with pytest.raises(BackupError, match="extra backup member"):
        postgres.verify(archive)


def test_partial_download_never_publishes_or_overwrites(tmp_path, monkeypatch):
    def interrupted(port, path):
        path.write_bytes(b"partial")
        if path.suffix == ".tar":
            raise OSError("interrupted")

    monkeypatch.setattr(transfer, "forward", lambda *args: nullcontext(8080))
    monkeypatch.setattr(transfer, "fetch", interrupted)
    with pytest.raises(OSError, match="interrupted"):
        transfer.download("kubectl", "test", ARCHIVE, tmp_path)
    assert not list(tmp_path.iterdir())
    previous = tmp_path / ARCHIVE
    previous.write_bytes(b"previous")
    with pytest.raises(BackupError, match="already exists"):
        transfer.download("kubectl", "test", ARCHIVE, tmp_path)
    assert previous.read_bytes() == b"previous"
