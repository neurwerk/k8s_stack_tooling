# Development

- [Add-on helpers](addon-helpers.md): public Job and payload-staging helpers for thin product commands.

## Local environment

Run `uv` from the project being changed: the repository root for the image package, `cli_tools/<project>/` for a workstation CLI, or `services/<project>/` for a host service. Each project's `pyproject.toml` specifies its Python requirement. Use the versions in the applicable `.tool-versions` through `mise exec -- <command>` when using mise. The root Node.js tool is needed by DocumentDB provisioning tests.

From the selected project directory:

```bash
uv lock --check
uv sync --frozen --dev
uv run --frozen ruff check .
uv run --frozen ruff format --check .
uv run --frozen ty check
uv run --frozen pytest
uv build
```

For Inference Runtime Manager, LDAP Directory, Monitoring Email and OpenSearch Logs, replace the `pytest` line with `uv run --frozen python -m unittest discover -s tests`. Inference CI also validates the packaged Compose configuration with Docker and placeholder values.

## Select affected tests

From the Tooling root, run `python3 -IBS scripts/test.py --list` to preview the commands, then omit `--list` to check locks and run the selected tests. The [runner](../../scripts/test.py) compares your branch, working tree and untracked files with the merge base of `origin/main`. Use `--base <ref>` for a different comparison or `--all` for every project and adapter.

[CLI Quality](../../.github/workflows/cli-quality.yaml) uses the same selection and adds lint, formatting, type checks, builds and integration checks. Run those project checks separately. Root `ty check` includes `scripts/`. Keep `SOURCES` and `SUITES` in sync with moved modules and their local consumers. Unknown paths or missing suites select all projects; root Markdown and `docs/` alone select none.

## Command and configuration changes

Register image commands in the root `pyproject.toml` and workstation commands in their own project's `pyproject.toml`. Keep configuration parsing with each command.

Check both the command implementation and the calling chart when changing workload inputs. Deployment configuration belongs in Base or the owning add-on, not this repository. Follow the [contribution guide](../../.github/CONTRIBUTING.md) and use [release adoption](../releases.md) when a change needs publication.
