"""Build the tagged project twice and verify both distributions before publication."""

import hashlib
import os
import re
import subprocess
import tarfile
import tomllib
import zipfile
from configparser import ConfigParser
from email.parser import BytesParser
from pathlib import Path

PYTHON = "3.12.14"
TAGS = {"k8s-stack-tooling": "v", "openbao-stack-setup": "stack-setup-v"}


class EntryPoints(ConfigParser):
    def optionxform(self, optionstr: str) -> str:
        """Command names are case-sensitive."""
        return optionstr


def build(root: Path) -> None:
    os.environ["SOURCE_DATE_EPOCH"] = subprocess.check_output(
        ["git", "show", "-s", "--format=%ct", "HEAD"], text=True
    ).strip()
    subprocess.run(["uv", "python", "install", PYTHON], check=True)
    constraints = Path(__file__).with_name("build-constraints.txt")
    for output in ("python-dist", "python-dist-repeat"):
        subprocess.run(
            [
                "uv",
                "build",
                "--python",
                PYTHON,
                "--build-constraint",
                str(constraints),
                "--out-dir",
                str(root / output),
            ],
            check=True,
        )


def verify(root: Path, name: str, version: str, requires_python: str) -> None:
    dist = root / "python-dist"
    stem = f"{name.replace('-', '_')}-{version}"
    wheel = f"{stem}-py3-none-any.whl"
    sdist = f"{stem}.tar.gz"
    with zipfile.ZipFile(dist / wheel) as binary:
        metadata = binary.read(f"{stem}.dist-info/METADATA")
        if name == "openbao-stack-setup":
            commands = EntryPoints(interpolation=None)
            commands.read_string(binary.read(f"{stem}.dist-info/entry_points.txt").decode())
            command = commands.get("console_scripts", "stack-setup", fallback="")
            if command != "openbao_stack_setup.main:main":
                raise SystemExit("Setup wheel lacks the installed stack-setup command")
    with tarfile.open(dist / sdist) as source:
        stream = source.extractfile(f"{stem}/PKG-INFO")
        if stream is None:
            raise SystemExit("Source distribution has no package metadata")
        source_metadata = stream.read()
    for payload in (metadata, source_metadata):
        parsed = BytesParser().parsebytes(payload)
        if (parsed["Name"], parsed["Version"], parsed["Requires-Python"]) != (
            name,
            version,
            requires_python,
        ):
            raise SystemExit("Distribution metadata does not match tagged project")
    checksums = []
    for filename in sorted((wheel, sdist)):
        payload = (dist / filename).read_bytes()
        if payload != (root / "python-dist-repeat" / filename).read_bytes():
            raise SystemExit("Repeated Python distribution builds differ")
        checksums.append(f"{hashlib.sha256(payload).hexdigest()}  {filename}\n")
    (dist / "SHA256SUMS").write_text("".join(checksums))


def main() -> None:
    project = tomllib.loads(Path("pyproject.toml").read_text())["project"]
    name, version = project["name"], project["version"]
    if (
        name not in TAGS
        or not re.fullmatch(r"[0-9]+\.[0-9]+\.[0-9]+", version)
        or os.environ["RELEASE_TAG"] != TAGS[name] + version
    ):
        raise SystemExit("Release tag and Python project disagree")
    root = Path(os.environ["RUNNER_TEMP"])
    build(root)
    verify(root, name, version, project["requires-python"])


if __name__ == "__main__":
    main()
