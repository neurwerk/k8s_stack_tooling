# Manual PostgreSQL backups

Run `stack-backup` from `cli_tools/stack_backup/` on a trusted workstation. Use the [encrypted backup chart](https://github.com/neurwerk/k8s_stack_base/blob/main/docs/operations/README.md#manual-postgresql-backups) for each selected server. Check the recipient, available storage and [restore requirements](https://github.com/neurwerk/docs_dev/blob/main/operations/postgres-backups.md) first.

Use an explicit Kubernetes context and an existing private output directory on a filesystem that supports hard links. The operator needs access to read the suspended CronJob, create and follow Jobs, read Pod status and collector logs, and forward a local port to the download Deployment using `kubectl`. The CLI does not need the database password or the recipient's private key.

```sh
uv run --frozen stack-backup create postgres-auth postgres-operations \
  --context example --output /secure/backups
```

Select one or both targets. The command runs them sequentially and stops on failure. It prints each Job name before submission and the archive name after completion. If submission or completion is uncertain, check the named Job before starting another. To retry a transfer, use the completed filename from the `collect` container:

```sh
archive=postgres-auth-2026-01-01T10-00-00Z-0123456789ab.tar
uv run --frozen stack-backup download "$archive" --context example --output /secure/backups
uv run --frozen stack-backup verify "/secure/backups/$archive"
```

Downloads publish the archive and adjacent `.sha256` file only after checking the archive layout and both checksum layers. Existing files are never replaced. `verify` repeats these checks offline. It cannot prove who produced the archive, that the recipient can decrypt it or that a restore will succeed.
