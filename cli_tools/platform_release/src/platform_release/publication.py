"""Validate publication gates, sign and follow exact-target publication evidence."""

from __future__ import annotations

import argparse
import json
import tempfile
import time
from collections.abc import Callable, Sequence
from pathlib import Path
from typing import cast

from platform_release import sources
from platform_release.commands import CommandRunner
from platform_release.evidence import inspect_progress, plan, require_ci
from platform_release.prompts import Prompt, TerminalPrompt, _confirm
from platform_release.sources import (
    SHA_PATTERN,
    ReleaseError,
    Repository,
    StaleTargetError,
    _checked,
    _clean_target,
    _gh,
    _optional_prose,
    _ref_exists,
    _remote_tag_exists,
    _tag,
)

DEFAULT_EXPECTED_SIGNER_FINGERPRINT = "SHA256:+rDcofrsfRE3ElJJxnUVoB3gmoEzZJUrisDqLZMHimw"


POLL_ATTEMPTS = 30


POLL_SECONDS = 2


def _require_publish_preconditions(
    runner: CommandRunner,
    repository: Repository,
    tag: str,
    signing_public_key: Path,
) -> str:
    """Check all mutable-release preconditions before creating a local signed tag."""
    _public_key_path(signing_public_key)
    target_commit = _clean_target(runner, repository)
    if _tag(_checked(runner, ("git", "show", "HEAD:VERSION"), cwd=repository.path)) != tag:
        raise ReleaseError("requested tag does not match the release commit VERSION")
    proposal = plan(runner, repository, tag)
    previous = _checked(
        runner,
        (
            "uv",
            "run",
            "--frozen",
            "python",
            "scripts/platform_release.py",
            "previous-tag",
            "--release-root",
            ".",
        ),
        cwd=repository.path,
    )
    if previous != cast(dict[str, object], proposal["status"])["latest_published"]:
        raise ReleaseError("release provenance must name the latest verified published predecessor")
    _release_pr_gate(runner, repository, tag, target_commit)
    if _ref_exists(runner, repository, f"refs/tags/{tag}") or _remote_tag_exists(
        runner, repository, tag
    ):
        raise ReleaseError(f"final tag {tag} already exists")
    staging = f"release-staging/{tag}"
    if _remote_tag_exists(runner, repository, staging):
        raise ReleaseError(f"staging tag {staging} already exists; do not retry automatically")
    _require_signing_key(runner, signing_public_key)
    _checked(runner, ("make", "check"), cwd=repository.path, live=True)
    _checked(runner, ("make", "release-check"), cwd=repository.path, live=True)
    return target_commit


def _public_key_path(path: Path) -> Path:
    key = path.expanduser()
    if key.suffix != ".pub" or key.is_symlink() or not key.is_file():
        raise ReleaseError("signing key must be an existing public .pub file")
    return key


def approved_public_key(runner: CommandRunner, path: Path) -> str:
    """Validate the same pinned SSH public key for Base, Tooling and setup."""
    key = _public_key_path(path)
    text = key.read_text().strip()
    if not text.startswith("ssh-") or "\n" in text:
        raise ReleaseError("signing file must contain one SSH public key")
    fields = _checked(runner, ("ssh-keygen", "-lf", str(key), "-E", "sha256")).split()
    if len(fields) < 2 or fields[1] != DEFAULT_EXPECTED_SIGNER_FINGERPRINT:
        raise ReleaseError("public key fingerprint is not the approved signer")
    return text


def _require_signing_key(runner: CommandRunner, signing_public_key: Path) -> None:
    """Require the approved public key and its already-loaded SSH-agent identity."""
    approved_public_key(runner, signing_public_key)
    fingerprints = _checked(runner, ("ssh-add", "-l"))
    if DEFAULT_EXPECTED_SIGNER_FINGERPRINT not in [
        line.split()[1] for line in fingerprints.splitlines() if len(line.split()) >= 2
    ]:
        raise ReleaseError("approved signing key is not available from ssh-agent")


def _release_pr_gate(runner: CommandRunner, repository: Repository, tag: str, target: str) -> None:
    """Require the exact merged release PR and actual required checks, not extra reviews."""
    prs = sources._release_prs(runner, repository, "merged", tag)
    matches = [
        pr
        for pr in prs
        if isinstance(pr.get("mergeCommit"), dict) and pr["mergeCommit"].get("oid") == target
    ]
    if len(matches) != 1:
        raise ReleaseError(
            "remote main must be the exact merged release PR commit; "
            "merge the release PR manually, or stop for provenance review if main advanced"
        )
    pr = matches[0]
    if not SHA_PATTERN.fullmatch(pr.get("headRefOid", "")):
        raise ReleaseError("release PR head must be an exact commit")
    _gh(runner, repository, "pr", "checks", str(pr["number"]), "--required")
    require_ci(runner, repository, pr["headRefOid"])


def _show_evidence(runner: CommandRunner, repository: Repository) -> None:
    """Display committed release evidence for validation and publication."""
    tag = _tag(_checked(runner, ("git", "show", "HEAD:VERSION"), cwd=repository.path))
    for path in ("CHANGELOG.md", "release/manifest.yaml", f"release/migrations/{tag}.md"):
        content = (
            _checked(runner, ("git", "show", f"HEAD:{path}"), cwd=repository.path)
            if path == "release/manifest.yaml"
            else _optional_prose(runner, repository, "HEAD", path)
        )
        print(f"\n--- {path} ---\n{content}")
    print(
        "Review this release's notes, release files and upgrade instructions before proceeding. "
        "No cluster or adoption action is authorized."
    )


def _signed_tag_object(
    runner: CommandRunner, repository: Repository, tag: str, public_key: Path, target: str
) -> str:
    """Keep Base's full signed-tag verification after the shared signing operation."""
    tag_object = _create_signed_tag(runner, repository, tag, public_key, target)
    _checked(runner, ("make", "release-check", f"TAG={tag}"), cwd=repository.path, live=True)
    _checked(runner, ("bash", "scripts/verify_release_tag.sh", tag, target), cwd=repository.path)
    return tag_object


def _create_signed_tag(
    runner: CommandRunner,
    repository: Repository,
    tag: str,
    public_key: Path,
    target: str,
    *,
    message: str | None = None,
) -> str:
    """Create one annotated SSH-signed tag without replacing an existing ref."""
    _checked(
        runner,
        (
            "git",
            "-c",
            "gpg.format=ssh",
            "-c",
            f"user.signingkey={public_key.expanduser()}",
            "tag",
            "-s",
            "-a",
            tag,
            "-m",
            message or f"Platform {tag}",
            target,
        ),
        cwd=repository.path,
    )
    tag_object = _checked(runner, ("git", "rev-parse", f"{tag}^{{tag}}"), cwd=repository.path)
    if SHA_PATTERN.fullmatch(tag_object) is None:
        raise ReleaseError("Git did not create an annotated tag object")
    return tag_object


def _dispatch_tag_creation(
    runner: CommandRunner,
    repository: Repository,
    tag: str,
    tag_object: str,
    target_commit: str,
) -> None:
    """Stage the immutable tag object and dispatch Base's protected-tag workflow."""
    staging = f"release-staging/{tag}"
    if sources._repository(runner, repository.path) != repository:
        raise ReleaseError("repository identity changed before staging")
    if _clean_target(runner, repository) != target_commit:
        raise ReleaseError("release target changed before staging")
    if _remote_tag_exists(runner, repository, tag) or _remote_tag_exists(
        runner, repository, staging
    ):
        raise ReleaseError("remote tag appeared before staging; inspect continue")
    _checked(
        runner,
        ("git", "push", "--no-follow-tags", "origin", f"{tag_object}:refs/tags/{staging}"),
        cwd=repository.path,
    )
    _checked(
        runner,
        (
            "gh",
            "workflow",
            "run",
            "Create Platform Release Tag",
            "--repo",
            repository.slug,
            "--ref",
            repository.default_branch,
            "-f",
            f"tag={tag}",
            "-f",
            f"tag_object={tag_object}",
            "-f",
            f"target_commit={target_commit}",
        ),
    )


def _wait_for(
    runner: CommandRunner,
    command: Sequence[str],
    predicate: Callable[[str], bool],
    sleep: Callable[[float], None],
) -> None:
    """Poll a read-only command until it returns a successful expected result."""
    for attempt in range(POLL_ATTEMPTS):
        result = runner.run(command)
        if result.returncode == 0 and predicate(result.stdout.strip()):
            return
        if attempt + 1 < POLL_ATTEMPTS:
            sleep(POLL_SECONDS)
    raise ReleaseError("timed out waiting for Base release workflows; do not retry automatically")


def _wait_for_publication(
    runner: CommandRunner,
    repository: Repository,
    tag: str,
    tag_object: str,
    sleep: Callable[[float], None],
    target: str | None = None,
) -> None:
    """Wait for protected-tag creation and the resulting GitHub Release."""
    _wait_for(
        runner,
        ("gh", "api", f"repos/{repository.slug}/git/ref/tags/{tag}", "--jq", ".object.sha"),
        lambda value: value == tag_object,
        sleep,
    )
    if target is not None:
        _verify_workflows(runner, repository, tag, target, sleep)
    _wait_for(
        runner,
        (
            "gh",
            "release",
            "view",
            tag,
            "--repo",
            repository.slug,
            "--json",
            "tagName,url,isDraft,isPrerelease",
        ),
        lambda value: _release_matches(value, tag),
        sleep,
    )


def _release_matches(value: str, tag: str) -> bool:
    """Return whether GitHub release JSON identifies the requested release tag."""
    try:
        release: object = json.loads(value)
        if not isinstance(release, dict):
            return False
        return (
            tag == release.get("tagName")
            and release.get("isDraft") is False
            and release.get("isPrerelease") is False
        )
    except json.JSONDecodeError:
        return False


def publish(
    runner: CommandRunner,
    repository: Repository,
    args: argparse.Namespace,
    sleep: Callable[[float], None] = time.sleep,
    prompt: Prompt | None = None,
) -> str:
    """Perform the explicitly confirmed staged publication handoff to Base workflows."""
    tag = _tag(args.tag)
    target_commit = _require_publish_preconditions(
        runner,
        repository,
        tag,
        args.signing_public_key,
    )
    _show_evidence(runner, repository)
    _confirm(prompt or TerminalPrompt(), "PUBLISH", repository, tag, target_commit, args.confirm)
    if _clean_target(runner, repository) != target_commit:
        raise StaleTargetError("default branch changed while checking or confirming")
    if sources._repository(runner, repository.path) != repository:
        raise ReleaseError("repository identity changed before publication")
    _release_pr_gate(runner, repository, tag, target_commit)
    tag_object = _signed_tag_object(runner, repository, tag, args.signing_public_key, target_commit)
    _dispatch_tag_creation(runner, repository, tag, tag_object, target_commit)
    _wait_for_publication(runner, repository, tag, tag_object, sleep, target_commit)
    return f"Published {tag} through Base workflows. No client or cluster actions performed."


def _verify_workflows(
    runner: CommandRunner,
    repository: Repository,
    tag: str,
    target: str,
    sleep: Callable[[float], None] = time.sleep,
) -> None:
    """Poll read-only workflow evidence, distinguishing pending from exact-target failure."""
    detail = "verification run has not appeared"
    for attempt in range(POLL_ATTEMPTS):
        runs = json.loads(
            _gh(
                runner,
                repository,
                "run",
                "list",
                "--workflow",
                "release.yaml",
                "--commit",
                target,
                "--branch",
                tag,
                "--event",
                "push",
                "--limit",
                "100",
                "--json",
                "headSha,headBranch,status,conclusion",
            )
        )
        exact = [r for r in runs if r.get("headSha") == target and r.get("headBranch") == tag]
        if exact and exact[0]["status"] == "completed":
            if exact[0]["conclusion"] != "success":
                raise ReleaseError(
                    f"Verify Platform Release for {tag} {target}: {exact[0]['conclusion']}"
                )
            complete, detail = _publication_complete(runner, repository, tag)
            if complete:
                return
        elif exact:
            detail = f"verification is {exact[0]['status']}"
        if attempt + 1 < POLL_ATTEMPTS:
            sleep(POLL_SECONDS)
    raise ReleaseError(
        f"timed out waiting for {tag}: {detail}; use continue --tag {tag} to recheck"
    )


def _publication_complete(
    runner: CommandRunner, repository: Repository, tag: str
) -> tuple[bool, str]:
    """Correlate workflow_run by artifact, never by its default-branch SHA or timing."""
    publications = json.loads(
        _gh(
            runner,
            repository,
            "run",
            "list",
            "--workflow",
            "publish-release.yaml",
            "--event",
            "workflow_run",
            "--limit",
            "20",
            "--json",
            "databaseId,status,conclusion",
        )
    )
    uncorrelated_failures = []
    for run in publications:
        with tempfile.TemporaryDirectory(prefix="platform-release-") as directory:
            result = runner.run(
                (
                    "gh",
                    "run",
                    "download",
                    str(run["databaseId"]),
                    "--repo",
                    repository.slug,
                    "--name",
                    "published-platform-release",
                    "--dir",
                    directory,
                )
            )
            identity = Path(directory) / "release-tag.txt"
            if (
                result.returncode == 0
                and identity.is_file()
                and identity.read_text().strip() == tag
            ):
                if run["status"] != "completed":
                    return False, f"publication run {run['databaseId']} is {run['status']}"
                if run["conclusion"] != "success":
                    raise ReleaseError(
                        f"publication run {run['databaseId']} for {tag}: {run['conclusion']}"
                    )
                return True, "published"
        if run["status"] == "completed" and run["conclusion"] != "success":
            uncorrelated_failures.append(f"{run['databaseId']} ({run['conclusion']})")
    detail = "publication identity artifact not available (pending, absent or expired)"
    if uncorrelated_failures:
        detail += "; uncorrelated failed runs: " + ", ".join(uncorrelated_failures)
    return False, detail


def continue_release(
    runner: CommandRunner,
    repository: Repository,
    tag: str | None,
    sleep: Callable[[float], None] = time.sleep,
) -> dict[str, object]:
    """Recheck an existing final publication without replaying any release mutation."""
    progress = inspect_progress(runner, repository, tag)
    if progress["remote_final_object"]:
        if not progress["local_signed_object"]:
            raise ReleaseError(
                "fetch the final signed tag into the release checkout separately, then continue"
            )
        status = cast(dict[str, object], progress["status"])
        _wait_for_publication(
            runner,
            repository,
            cast(str, status["tag"]),
            cast(str, progress["remote_final_object"]),
            sleep,
            cast(str, progress["local_signed_commit"]),
        )
        progress["publication_verified"] = True
        progress["release_state"] = "published"
        progress["release_url"] = (
            f"https://github.com/{repository.slug}/releases/tag/{status['tag']}"
        )
        progress["verifier_status"] = "success"
        progress["next_action"] = (
            "Publication verified. No client adoption or cluster action authorized."
        )
    return progress
