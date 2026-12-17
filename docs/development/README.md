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

These commands follow [CLI Quality](../../.github/workflows/cli-quality.yaml). In `cli_tools/inference_runtime_manager/`, replace `pytest` with `uv run --frozen python -m unittest discover -s tests`; its CI also validates the packaged Compose configuration with Docker and the placeholder environment defined in the workflow. LDAP Directory and OpenSearch Logs have no test step. Monitoring Email checks `monitoring-email --help` instead of running `pytest`.

There is no Makefile. Run the relevant project's checks rather than a workspace-wide `make` target. The root package's tests live in [tests/](../../tests/); standalone projects keep their own tests alongside their source.

## Command and configuration changes

Register image commands in the root `pyproject.toml` and workstation commands in their own project's `pyproject.toml`. Keep configuration parsing with each command.

Check both the command implementation and the calling chart when changing workload inputs. Deployment configuration belongs in Base or the owning add-on, not this repository. Follow the [contribution guide](../../.github/CONTRIBUTING.md) and use [release adoption](../releases.md) when a change needs publication.
