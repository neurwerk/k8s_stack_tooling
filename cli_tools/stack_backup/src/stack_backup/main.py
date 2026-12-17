"""Run manual backups from Base templates and verify copies on the workstation."""

import argparse
import http.client
import os
import shutil
import sys
import tarfile
import uuid
from collections.abc import Sequence
from pathlib import Path

from k8s_stack_tooling.api.jobs import JobError, job_api_client, read_job_summary, wait_for_job
from kubernetes import client
from kubernetes.client.exceptions import ApiException
from urllib3.exceptions import HTTPError

from stack_backup import BackupError, postgres
from stack_backup.transfer import download


def create(context: str, target: str) -> str:
    """Submit the inspected template once, then follow that exact Job and its collector."""
    namespace = f"infra-{target}"
    name = f"{target}-backup-{uuid.uuid4().hex[:12]}"

    def completed_archive(line: str) -> str | None:
        prefix = "Completed encrypted archive: "
        archive = line.removeprefix(prefix).rstrip("\n")
        if line.startswith(prefix) and postgres.archive_target(archive) == target:
            return archive
        return None

    with job_api_client(context=context) as api:
        batch = client.BatchV1Api(api)
        cron = batch.read_namespaced_cron_job(
            f"{target}-backup", namespace, _request_timeout=(5, 30)
        )
        spec = postgres.job_spec(cron, target)
        job = client.V1Job(
            api_version="batch/v1",
            kind="Job",
            metadata=client.V1ObjectMeta(name=name, namespace=namespace),
            spec=spec,
        )
        print(f"Submitting {namespace}/{name}", flush=True)
        try:
            created = batch.create_namespaced_job(namespace, job, _request_timeout=(5, 30))
            uid = created.metadata.uid
        except (ApiException, HTTPError, OSError, ValueError, AttributeError) as error:
            raise BackupError(
                "Submission uncertain; inspect the named Job before retrying."
            ) from error
        if not uid:
            raise BackupError("Missing Job UID; inspect the named Job before retrying.")
        status = wait_for_job(
            batch, namespace=namespace, name=name, uid=uid, seconds=spec.active_deadline_seconds
        )
        if status != "complete":
            raise BackupError(f"Backup Job {status}; inspect the named Job before retrying.")
        result = read_job_summary(
            client.CoreV1Api(api),
            namespace=namespace,
            name=name,
            uid=uid,
            container="collect",
            summarize=completed_archive,
            max_bytes=512,
        )
        if result.summary is None:
            raise BackupError("Job completed; could not confirm the archive name for download.")
        return result.summary


def main(arguments: Sequence[str] | None = None) -> int:
    """Select explicit targets; local verification requires no Kubernetes access."""
    parser = argparse.ArgumentParser(prog="stack-backup", description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    run = commands.add_parser("create", help="Run selected backups sequentially and download each.")
    run.add_argument("targets", nargs="+", choices=postgres.TARGETS)
    retry = commands.add_parser("download", help="Retry a download without creating another Job.")
    retry.add_argument("archive", help="Completed archive filename")
    for action in (run, retry):
        action.add_argument("--context", required=True, help="Explicit Kubernetes context")
        action.add_argument(
            "--output", type=Path, required=True, help="Existing destination directory"
        )
    verify = commands.add_parser(
        "verify",
        help="Check local archive layout and checksums offline.",
        description="Check the archive and both encrypted files without decrypting or restoring.",
    )
    verify.add_argument("archives", type=Path, nargs="+")
    args = parser.parse_args(arguments)
    try:
        if args.command == "verify":
            for path in args.archives:
                postgres.verify(path)
                print(f"Checksums verified: {path.name}")
            return 0

        kubectl = shutil.which("kubectl")
        if kubectl is None or not args.context.strip():
            raise BackupError("A nonempty context and kubectl are required.")
        if not args.output.is_dir() or not os.access(args.output, os.W_OK | os.X_OK):
            raise BackupError("Choose a writable output directory.")
        if args.command == "download":
            download(kubectl, args.context, args.archive, args.output)
            print(f"Downloaded and verified checksums: {args.archive}")
            return 0
        if len(set(args.targets)) != len(args.targets):
            raise BackupError("Select each target only once.")
        for target in args.targets:
            archive = create(args.context, target)
            print(f"Completed archive (use download to retry): {archive}", flush=True)
            download(kubectl, args.context, archive, args.output)
            print(f"Downloaded and verified checksums: {archive}")
    except (BackupError, JobError) as error:
        print(f"error: {error}", file=sys.stderr)
        return 1
    except (
        ApiException,
        HTTPError,
        http.client.HTTPException,
        OSError,
        tarfile.TarError,
        AttributeError,
        ValueError,
        TypeError,
    ):
        print(f"error: {args.command} failed; check the target and file status.", file=sys.stderr)
        return 1
    return 0
