"""Identify the release repository, its remote refs and isolated checkouts."""

from __future__ import annotations

import json
import re
import time
from collections.abc import Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any, cast

from platform_release.commands import CommandRunner

SEMVER_PATTERN = re.compile(r"^v(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)$")


SHA_PATTERN = re.compile(r"^[0-9a-f]{40}$")


class ReleaseError(RuntimeError):
    """Raised when release preconditions or an external command fail."""


class StaleTargetError(ReleaseError):
    """Require fresh validation and authorization after the remote tip moves."""


@dataclass(frozen=True)
class Repository:
    """Describe the validated public Base repository."""

    path: Path
    slug: str
    default_branch: str


def _checked(
    runner: CommandRunner, arguments: Sequence[str], *, cwd: Path | None = None, live: bool = False
) -> str:
    """Run a command and raise a concise error if it fails."""
    if live:
        print(f"\nRunning {' '.join(arguments)}", flush=True)
    started = time.monotonic()
    result = runner.run_live(arguments, cwd=cwd) if live else runner.run(arguments, cwd=cwd)
    if live:
        print(
            f"{'FAIL' if result.returncode else 'PASS'} {' '.join(arguments)} "
            f"({time.monotonic() - started:.1f}s)"
        )
    if result.returncode != 0:
        detail = result.stderr.strip() or result.stdout.strip() or f"exit {result.returncode}"
        raise ReleaseError(f"{arguments[0]} failed: {detail}")
    return result.stdout.strip()


def _ref_exists(runner: CommandRunner, repository: Repository, ref: str) -> bool:
    """Return whether a local Git ref exists, rejecting unexpected Git failures."""
    result = runner.run(("git", "rev-parse", "--verify", "--quiet", ref), cwd=repository.path)
    if result.returncode == 0:
        return True
    if result.returncode == 1:
        return False
    raise ReleaseError(f"git could not inspect {ref}: {result.stderr.strip()}")


def _gh(runner: CommandRunner, repository: Repository, *arguments: str) -> str:
    """Run a repository-scoped GitHub CLI command through the checked boundary."""
    return _checked(runner, ("gh", *arguments, "--repo", repository.slug))


def _remote_tag_exists(runner: CommandRunner, repository: Repository, tag: str) -> bool:
    """Return whether GitHub reports a final or staging tag by exact name."""
    return bool(_remote_ref(runner, repository, f"refs/tags/{tag}"))


def _remote_ref(runner: CommandRunner, repository: Repository, ref: str) -> str:
    """Read an exact remote ref; transport failures are not absence."""
    output = _checked(runner, ("git", "ls-remote", "origin", ref), cwd=repository.path)
    matches = [line.split() for line in output.splitlines() if line.split()[-1] == ref]
    if not matches:
        return ""
    if len(matches) != 1 or len(matches[0]) != 2 or not SHA_PATTERN.fullmatch(matches[0][0]):
        raise ReleaseError(f"invalid remote ref response for {ref}")
    return matches[0][0]


def _latest(runner: CommandRunner, repository: Repository) -> str:
    """Verify the latest published stable tag against the exact remote object."""
    tag = _gh(runner, repository, "release", "view", "--json", "tagName", "--jq", ".tagName")
    tag = _tag(tag)
    local = _checked(runner, ("git", "rev-parse", f"refs/tags/{tag}^{{tag}}"), cwd=repository.path)
    if local != _remote_ref(runner, repository, f"refs/tags/{tag}"):
        raise ReleaseError(
            "latest release tag differs locally; fetch verified tags in a release checkout"
        )
    _checked(runner, ("bash", "scripts/verify_release_tag.sh", tag, tag), cwd=repository.path)
    return tag


def _repository(runner: CommandRunner, path: Path) -> Repository:
    """Validate that path is a public GitHub repository before every operation."""
    resolved = path.expanduser().resolve()
    if not resolved.is_dir():
        raise ReleaseError("Base repository path does not exist; pass --base-repo explicitly")
    if _checked(runner, ("git", "rev-parse", "--is-inside-work-tree"), cwd=resolved) != "true":
        raise ReleaseError("Base repository path is not a Git worktree")
    remote = _checked(runner, ("git", "remote", "get-url", "--all", "origin"), cwd=resolved)
    slug = _github_slug(remote)
    push_urls = _checked(
        runner, ("git", "remote", "get-url", "--push", "--all", "origin"), cwd=resolved
    )
    if push_urls != remote:
        raise ReleaseError("origin must have one push destination matching the selected repository")
    response = _checked(
        runner, ("gh", "repo", "view", slug, "--json", "nameWithOwner,isPrivate,defaultBranchRef")
    )
    try:
        metadata = cast(dict[str, object], json.loads(response))
        name = metadata["nameWithOwner"]
        private = metadata["isPrivate"]
        default = cast(dict[str, object], metadata["defaultBranchRef"])["name"]
    except (KeyError, TypeError, json.JSONDecodeError) as error:
        raise ReleaseError("GitHub returned invalid repository metadata") from error
    if name != slug or private is not False or not isinstance(default, str) or not default:
        raise ReleaseError(
            "Base must be an accessible public GitHub repository with a default branch"
        )
    return Repository(path=resolved, slug=slug, default_branch=default)


def _github_slug(remote: str) -> str:
    """Extract owner/repository from supported GitHub origin URL forms."""
    match = re.fullmatch(
        r"(?:https://github\.com/|git@github\.com:)([A-Za-z0-9-]+)/"
        r"([A-Za-z0-9_-][A-Za-z0-9_.-]*?)(?:\.git)?",
        remote,
    )
    if match is None:
        raise ReleaseError("Base origin must be a github.com owner/repository remote")
    return f"{match.group(1)}/{match.group(2)}"


def _release_checkout(
    runner: CommandRunner,
    repository: Repository,
    root: Path | None,
    *,
    pr: dict[str, Any] | None = None,
) -> Repository:
    """Prepare an isolated exact target, preserving original files and shared history."""
    verified = _repository(runner, repository.path)
    if verified != repository:
        raise ReleaseError("repository identity changed before local preparation")
    common = Path(
        _checked(
            runner,
            ("git", "rev-parse", "--path-format=absolute", "--git-common-dir"),
            cwd=repository.path,
        )
    ).resolve()
    if root is None:
        root = (
            repository.path.parent
            if repository.path.parent.name == "worktrees"
            else common.parent.parent / "worktrees"
        )
    root = root.expanduser().resolve()
    if root.is_relative_to(repository.path) or root.is_relative_to(common.parent):
        raise ReleaseError("worktree root must be outside the selected and primary checkouts")
    target = (
        pr["headRefOid"]
        if pr
        else _remote_ref(runner, repository, f"refs/heads/{repository.default_branch}")
    )
    if not target:
        raise ReleaseError("remote default branch is missing")
    path = root / f"platform-release-{repository.slug.replace('/', '-')}-{target}"
    checkout = Repository(path, repository.slug, repository.default_branch)
    if path.exists() or path.is_symlink():
        registered = _checked(
            runner, ("git", "worktree", "list", "--porcelain"), cwd=repository.path
        )
        if path.is_symlink() or f"worktree {path}\n" not in registered + "\n":
            raise ReleaseError(
                "release checkout path exists but is not a registered linked worktree"
            )
        linked_common = _checked(
            runner,
            ("git", "rev-parse", "--path-format=absolute", "--git-common-dir"),
            cwd=path,
        )
        if Path(linked_common).resolve() != common:
            raise ReleaseError("release checkout belongs to another repository")
        _clean_target(runner, checkout, target if pr else None)
    if pr:
        _fetch_pr(runner, repository, pr)
    else:
        _fetch_target(runner, repository, target)
    if not path.exists():
        root.mkdir(parents=True, exist_ok=True)
        _checked(
            runner,
            (
                "git",
                "worktree",
                "add",
                "--detach",
                str(path),
                target,
            ),
            cwd=repository.path,
        )
    _clean_target(runner, checkout, target if pr else None)
    print(f"Release checkout: {path}")
    return checkout


def _fetch_pr(runner: CommandRunner, repository: Repository, pr: dict[str, Any]) -> None:
    """Fetch only the PR source; rewritten PR heads never update shared refs."""
    _checked(
        runner,
        (
            "git",
            "fetch",
            "--no-recurse-submodules",
            "--write-fetch-head",
            "--no-prune",
            "--no-tags",
            "--refmap=",
            "origin",
            f"refs/pull/{pr['number']}/head",
        ),
        cwd=repository.path,
    )
    if (
        _checked(runner, ("git", "rev-parse", "FETCH_HEAD^{commit}"), cwd=repository.path)
        != pr["headRefOid"]
    ):
        raise StaleTargetError("release PR changed during fetch; select it again for a fresh check")
    _check_pr_head(runner, repository, pr)


def _fetch_target(runner: CommandRunner, repository: Repository, target: str) -> None:
    """Fetch the observed target without moving tracking refs, then verify its lineage."""
    tracking = f"refs/remotes/origin/{repository.default_branch}"
    previous = (
        _checked(runner, ("git", "rev-parse", f"{tracking}^{{commit}}"), cwd=repository.path)
        if _ref_exists(runner, repository, tracking)
        else ""
    )
    _checked(
        runner,
        (
            "git",
            "fetch",
            "--atomic",
            "--no-recurse-submodules",
            "--write-fetch-head",
            "--no-prune",
            "--no-tags",
            # Disable opportunistic updates through remote.origin.fetch as well.
            "--refmap=",
            "origin",
            f"refs/heads/{repository.default_branch}",
            "refs/tags/*:refs/tags/*",
        ),
        cwd=repository.path,
    )
    fetched = _checked(
        runner,
        ("git", "rev-parse", "FETCH_HEAD^{commit}"),
        cwd=repository.path,
    )
    if fetched != target or target != _remote_ref(
        runner, repository, f"refs/heads/{repository.default_branch}"
    ):
        raise StaleTargetError("remote tip changed during fetch; rerun for a fresh confirmation")
    if (
        previous
        and runner.run(
            ("git", "merge-base", "--is-ancestor", previous, fetched), cwd=repository.path
        ).returncode
        != 0
    ):
        raise ReleaseError(
            "remote default branch is not a verified fast-forward of the previous origin "
            "tracking commit; history may be rewritten or incomplete. Tracking ref unchanged."
        )


def _tag(version: str) -> str:
    """Normalize a strict version to its v-prefixed release tag."""
    value = version if version.startswith("v") else f"v{version}"
    if SEMVER_PATTERN.fullmatch(value) is None:
        raise ReleaseError("version must be strict SemVer in the form vX.Y.Z")
    return value


def next_patch(tag: str) -> str:
    """Return the next strict semantic patch tag."""
    match = SEMVER_PATTERN.fullmatch(tag)
    if match is None:
        raise ReleaseError("tag must be strict SemVer in the form vX.Y.Z")
    return f"v{match.group(1)}.{match.group(2)}.{int(match.group(3)) + 1}"


def _clean_target(
    runner: CommandRunner, repository: Repository, expected: str | None = None
) -> str:
    """Require a clean linked worktree at the selected SHA or remote default tip."""
    git_dir = _checked(runner, ("git", "rev-parse", "--git-dir"), cwd=repository.path)
    common = _checked(runner, ("git", "rev-parse", "--git-common-dir"), cwd=repository.path)
    if git_dir == common:
        raise ReleaseError("use a dedicated linked release worktree, not the primary checkout")
    if _checked(runner, ("git", "status", "--porcelain"), cwd=repository.path):
        raise ReleaseError("release checkout must be clean")
    target = _checked(runner, ("git", "rev-parse", "HEAD"), cwd=repository.path)
    expected = expected or _remote_ref(
        runner, repository, f"refs/heads/{repository.default_branch}"
    )
    if not SHA_PATTERN.fullmatch(target) or target != expected:
        raise StaleTargetError("release checkout must equal the exact remote target commit")
    return target


def _release_prs(
    runner: CommandRunner,
    repository: Repository,
    state: str,
    tag: str | None = None,
) -> list[dict[str, Any]]:
    """Inventory only same-repository release heads targeting the default branch."""
    command = [
        "gh",
        "pr",
        "list",
        "--repo",
        repository.slug,
        "--state",
        state,
        "--base",
        repository.default_branch,
        "--limit",
        "1000",
        "--json",
        "number,state,url,headRefName,headRefOid,mergeCommit,author,isCrossRepository,baseRefName,isDraft",
    ]
    if tag:
        command.extend(("--head", f"release/{tag}"))
    prs = cast(list[dict[str, Any]], json.loads(_checked(runner, command)))
    if len(prs) >= 1000:
        raise ReleaseError(
            "release PR inventory is truncated; narrow the target or inspect manually"
        )
    return [
        pr
        for pr in prs
        if (
            pr.get("isCrossRepository") is False
            and pr.get("baseRefName") == repository.default_branch
            and isinstance(pr.get("headRefName"), str)
            and pr["headRefName"].startswith("release/")
            and SEMVER_PATTERN.fullmatch(pr["headRefName"].removeprefix("release/"))
            and (tag is None or pr["headRefName"] == f"release/{tag}")
        )
    ]


def _optional_prose(runner: CommandRunner, repository: Repository, ref: str, path: str) -> str:
    if not _checked(
        runner, ("git", "ls-tree", "--name-only", ref, "--", path), cwd=repository.path
    ):
        return ""
    return _checked(runner, ("git", "show", f"{ref}:{path}"), cwd=repository.path)


def _check_pr_head(runner: CommandRunner, repository: Repository, selected: dict[str, Any]) -> None:
    """Require the selected PR to remain open, owned, and at its observed head."""
    prs = _release_prs(runner, repository, "open", selected["headRefName"].removeprefix("release/"))
    matches = [
        pr for pr in prs if pr.get("number") == selected["number"] and pr.get("state") == "OPEN"
    ]
    if len(matches) != 1 or matches[0].get("headRefOid") != selected["headRefOid"]:
        raise StaleTargetError(
            "release PR head or state changed; select it again for a fresh check"
        )
