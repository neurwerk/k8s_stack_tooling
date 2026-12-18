"""Run affected Tooling tests locally or select the same projects for CLI Quality."""

import argparse
import json
import os
import subprocess
import sys
from fnmatch import fnmatchcase
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
INFERENCE = "cli_tools/inference_runtime_manager"
RESOURCES = f"{INFERENCE}/src/inference_runtime_manager/resources"
CONNECTION = "cli_tools/connection_test"
SETUP = "cli_tools/openbao_stack_setup"
OPENROUTER = "cli_tools/openrouter_catalog_sync"
UNITTEST = ["python", "-m", "unittest", "discover", "-s"]
ADAPTERS = {
    "kokoro_onnx": {
        "name": "Kokoro adapter (Python 3.11, offline)",
        "project": f"{RESOURCES}/kokoro_onnx",
        "source": ".",
    },
    "nemotron_diarization": {
        "name": "Nemotron diarization protocol (Python 3.11, CPU)",
        "project": f"{RESOURCES}/nemotron_diarization/cpu",
        "source": "..",
    },
}
PROJECT_NAMES = {
    ".": "K8s Stack Tooling",
    SETUP: "OpenBao Stack Setup",
    OPENROUTER: "OpenRouter Catalog Sync",
    "cli_tools/ldap_directory": "LDAP Directory",
    "cli_tools/opensearch_logs": "OpenSearch Logs",
}

# Paths relative to tests/. A suite can be selected by its tests or by a source below.
SUITES = {
    "addons": ("test_addon*.py", "test_database_endpoints.py", "test_gateway_catalog_values.py"),
    "agentgateway": ("test_agentgateway_*.py",),
    "capture": ("test_request_capture_*.py",),
    "catalog": ("test_gateway_*.py",),
    "directory": (
        "api/test_keycloak_active_directory.py",
        "keycloak/test_upsert_active_directory.py",
    ),
    "documentdb": ("test_documentdb_provisioning.py",),
    "glitchtip": ("test_glitchtip_*.py",),
    "http": ("api/test_http.py",),
    "jobs": ("api/test_jobs.py",),
    "keycloak": (
        "api/test_keycloak.py",
        "keycloak/test_send_user_actions_email.py",
        "keycloak/test_upsert_oidc_client.py",
    ),
    "kubernetes": ("api/test_kubernetes.py",),
    "maintenance": ("maintenance/test_*.py",),
    "opensearch": ("opensearch/test_upsert_opensearch_user.py", "opensearch/test_provision.py"),
    "opensearch-glitchtip": ("opensearch/test_glitchtip_*.py",),
    "payloads": ("api/test_payloads.py",),
    "postgres": ("test_postgres_backup.py",),
    "scoped": ("keycloak/test_scoped_*.py",),
}

# Include consumers of local code, not CLIs locked to previously published wheels.
# Exact file rules take precedence over package defaults.
IDENTITY = {"keycloak", "directory", "scoped", "addons"}
CATALOG = {"catalog", "addons", OPENROUTER}
SOURCES = {
    "addons": {"addons"},
    "agentgateway_trust.py": {"agentgateway"},
    "api/http.py": IDENTITY | {"http", "kubernetes", "opensearch"},
    "api/jobs.py": {"jobs"},
    "api/keycloak.py": IDENTITY,
    "api/keycloak_active_directory.py": {"directory"},
    "api/kubernetes.py": {"kubernetes", "keycloak", "opensearch"},
    "api/payloads.py": {"payloads"},
    "gateway_catalog": CATALOG | {"agentgateway"},
    "gateway_catalog/catalog.py": CATALOG,
    "gateway_catalog/values.py": CATALOG,
    "gateway_catalog/metadata.py": CATALOG,
    "gateway_catalog/cli.py": {"catalog"},
    "gateway_catalog/refresh.py": {"catalog", OPENROUTER},
    "glitchtip": {"glitchtip"},
    "glitchtip/payload.py": {"glitchtip", SETUP},
    "keycloak": {"keycloak"},
    "keycloak/__init__.py": IDENTITY,
    "keycloak/admin.py": IDENTITY,
    "keycloak/active_directory.py": {"directory"},
    "keycloak/directory_config.py": {"directory"},
    "keycloak/identity.py": IDENTITY,
    "keycloak/oidc_config.py": {"scoped", "addons"},
    "keycloak/scoped.py": {"scoped", "addons"},
    "keycloak/upsert_active_directory.py": {"directory"},
    "keycloak/scoped_oidc.py": {"scoped", "addons"},
    "keycloak/scoped_service.py": {"scoped", "addons"},
    "maintenance": {"maintenance"},
    "opensearch": {"opensearch"},
    "opensearch_glitchtip": {"opensearch-glitchtip"},
    "postgres": {"postgres", "documentdb"},
    "postgres/backup.py": {"postgres"},
    "postgres/backup.sh": {"postgres"},
    "postgres/documentdb.py": {"documentdb"},
    "postgres/provision.js": {"documentdb"},
    "postgres/provision.sh": {"documentdb"},
    "postgres/verify.js": {"documentdb"},
    "request_capture": {"capture", "cli_tools/request_capture"},
}
TEST_INPUTS = {
    "addon_fixtures.py": "addons",
    "documentdb.test.cjs": "documentdb",
    "glitchtip_native/*": "glitchtip",
    "keycloak/check_capture_reader.py": "scoped",
}


def projects() -> set[str]:
    result = {".", CONNECTION, *ADAPTERS}
    for parent in ("cli_tools", "services"):
        for path in (ROOT / parent).glob("*"):
            project = path.relative_to(ROOT).as_posix()
            if project == CONNECTION or path.name.startswith("."):
                continue
            # A removed or moved project can leave an ignored local virtual environment.
            if not (path / "pyproject.toml").exists() and not subprocess.check_output(
                ["git", "ls-files", "--cached", "--others", "--exclude-standard", "--", project],
                cwd=ROOT,
            ):
                continue
            for required in ("pyproject.toml", "uv.lock", "src"):
                if not (path / required).exists():
                    sys.exit(f"Missing {project}/{required}")
            result.add(project)
    return result


def changed_files(base: str, ci: bool) -> set[str] | None:
    def git(*args: str) -> str:
        return os.fsdecode(subprocess.check_output(["git", *args], cwd=ROOT))

    try:
        # CI checks out the merge result or push tip. Locally include working tree edits.
        revisions = [base, "HEAD"] if ci else [git("merge-base", base, "HEAD").strip()]
        paths = git("diff", "--no-renames", "--name-only", "-z", *revisions, "--")
        if not ci:
            paths += git("ls-files", "--others", "--exclude-standard", "-z")
    except subprocess.CalledProcessError:
        print("Cannot determine changes; running all tests.", file=sys.stderr)
        return None
    return set(paths.split("\0")) - {""}


def affected(path: str, available: set[str]) -> set[str]:
    project = "/".join(path.split("/")[:2])
    if project == INFERENCE:
        for adapter in ADAPTERS:
            if path.startswith(f"{RESOURCES}/{adapter}/"):
                return {INFERENCE, adapter}
        return {INFERENCE, *ADAPTERS}
    if path == f"{SETUP}/src/openbao_stack_setup/glitchtip_payload.py":
        return {SETUP, "glitchtip"}
    if project in available:
        return {project}
    if path.startswith("docs/") or ("/" not in path and path.endswith(".md")):
        return set()
    if path.startswith("src/k8s_stack_tooling/"):
        source = path.removeprefix("src/k8s_stack_tooling/")
        return SOURCES.get(source, SOURCES.get(source.partition("/")[0], available))
    if path.startswith("tests/"):
        test = path.removeprefix("tests/")
        for pattern, suite in TEST_INPUTS.items():
            if fnmatchcase(test, pattern):
                return {suite}
        matches = {
            name for name, globs in SUITES.items() if any(fnmatchcase(test, g) for g in globs)
        }
        return matches or available
    return available


def test_args(project: str) -> list[str]:
    if project in {
        INFERENCE,
        "cli_tools/ldap_directory",
        "cli_tools/monitoring_email",
        "cli_tools/opensearch_logs",
    }:
        return [*UNITTEST, "tests"]
    return ["pytest"]


def select(files: set[str] | None) -> tuple[set[str], set[str], list[str]]:
    available = projects()
    if files is None:
        return available, set(SUITES), []
    selected: set[str] = set()
    for path in files:
        selected.update(affected(path, available))
    if "." in selected or selected - available - SUITES.keys():
        return available, set(SUITES), []

    suites = selected & SUITES.keys()
    paths: set[Path] = set()
    for suite in suites:
        for pattern in SUITES[suite]:
            matches = list((ROOT / "tests").glob(pattern))
            if not matches:
                # A moved or deleted test must not silently empty a selected suite.
                return available, set(SUITES), []
            paths.update(matches)
    if suites:
        selected.add(".")
    return selected & available, suites, sorted(str(p.relative_to(ROOT)) for p in paths)


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--list", action="store_true", help="show the selection without running it")
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--all", action="store_true", help="run every project")
    mode.add_argument("--base", default="origin/main", help="local comparison branch (origin/main)")
    mode.add_argument("--ci", metavar="SHA", help="write workflow outputs; empty SHA runs all")
    args = parser.parse_args()

    files = None
    if not args.all and args.ci != "":
        files = changed_files(args.ci or args.base, args.ci is not None)
    selected, suites, paths = select(files)
    adapters = [ADAPTERS[key] for key in sorted(selected & ADAPTERS.keys())]
    python_projects = selected - ADAPTERS.keys() - {CONNECTION}
    tests = {project: test_args(project) for project in sorted(python_projects)}
    if paths:
        tests["."].extend(paths)

    if args.ci is not None:
        matrix = [
            {
                "project": project,
                "name": PROJECT_NAMES.get(project, Path(project).name.replace("_", " ").title()),
                "tests": command,
                "suites": sorted(suites) if project == "." else [],
            }
            for project, command in tests.items()
        ]
        print(f"projects={json.dumps(matrix)}")
        print(f"adapters={json.dumps(adapters)}")
        print(f"connection={json.dumps(CONNECTION in selected)}")
        return

    def run(project: str, *command: str) -> None:
        print(f"{project}: {' '.join(command)}", flush=True)
        if not args.list:
            subprocess.run(command, cwd=ROOT / project, check=True)

    if not selected:
        print("No affected tests.")
    if CONNECTION in selected:
        run(CONNECTION, "bash", "tests/test_targets.sh")
    for project, command in tests.items():
        run(project, "uv", "lock", "--check")
        run(project, "uv", "run", "--frozen", *command)
    for adapter in adapters:
        project, source = adapter["project"], adapter["source"]
        run(project, "uv", "lock", "--check")
        run(project, "uv", "lock", "--project", f"{source}/cuda", "--check")
        command = ["uv", "run", "--frozen", *UNITTEST, f"{source}/tests"]
        run(project, "env", f"PYTHONPATH={source}", *command)


if __name__ == "__main__":
    main()
