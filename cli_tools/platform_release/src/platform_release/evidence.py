"""Inspect release status, PR checks and the next safe action without writing."""

from __future__ import annotations

import json
from dataclasses import asdict, dataclass
from typing import Any, Literal

from platform_release import sources
from platform_release.commands import CommandRunner
from platform_release.prompts import Prompt, _choose
from platform_release.sources import (
    ReleaseError,
    Repository,
    _checked,
    _gh,
    _latest,
    _ref_exists,
    _remote_ref,
    _remote_tag_exists,
    _tag,
    next_patch,
)


@dataclass(frozen=True)
class Status:
    """Store the read-only state used by status and plan."""

    repository: str
    path: str
    default_branch: str
    branch: str
    commit: str
    clean: bool
    version: str
    tag: str
    next_patch: str
    tag_exists: bool
    staging_tag_exists: bool
    latest_published: str
    remote_default_commit: str
    head_sync: str
    sync_note: str


def read_status(
    runner: CommandRunner, repository: Repository, requested_tag: str | None = None
) -> Status:
    """Read Git and GitHub state without changing either repository."""
    version = _checked(runner, ("git", "show", "HEAD:VERSION"), cwd=repository.path)
    tag = _tag(requested_tag or version)
    latest = _latest(runner, repository)
    commit = _checked(runner, ("git", "rev-parse", "HEAD"), cwd=repository.path)
    remote, sync, note = _head_sync(runner, repository, commit)
    return Status(
        repository=repository.slug,
        path=str(repository.path),
        default_branch=repository.default_branch,
        branch=_checked(runner, ("git", "branch", "--show-current"), cwd=repository.path),
        commit=commit,
        clean=not _checked(runner, ("git", "status", "--porcelain"), cwd=repository.path),
        version=version,
        tag=tag,
        next_patch=next_patch(latest),
        tag_exists=_ref_exists(runner, repository, f"refs/tags/{tag}")
        or _remote_tag_exists(runner, repository, tag),
        staging_tag_exists=_remote_tag_exists(runner, repository, f"release-staging/{tag}"),
        latest_published=latest,
        remote_default_commit=remote,
        head_sync=sync,
        sync_note=note,
    )


def _head_sync(runner: CommandRunner, repository: Repository, head: str) -> tuple[str, str, str]:
    """Compare the observed remote tip using only locally available Git history."""
    try:
        remote = _remote_ref(runner, repository, f"refs/heads/{repository.default_branch}")
    except ReleaseError:
        return (
            "",
            "unknown",
            "Remote tip unavailable; check connectivity separately. No fetch performed.",
        )
    if not remote:
        return "", "unknown", "Remote default ref is missing. No fetch performed."
    if remote == head:
        return remote, "equal", "HEAD equals the observed remote tip."
    if runner.run(
        ("git", "cat-file", "-e", f"{remote}^{{commit}}"), cwd=repository.path
    ).returncode:
        return (
            remote,
            "unknown",
            "Remote object is absent locally; history may be stale. Fetch separately.",
        )
    for ancestor, descendant, relation in ((head, remote, "behind"), (remote, head, "ahead")):
        result = runner.run(
            ("git", "merge-base", "--is-ancestor", ancestor, descendant), cwd=repository.path
        )
        if result.returncode == 0:
            return (
                remote,
                relation,
                "Compared against the observed remote tip using local ancestry.",
            )
        if result.returncode != 1:
            return remote, "unknown", "Local ancestry check failed; inspect history separately."
    shallow = _checked(runner, ("git", "rev-parse", "--is-shallow-repository"), cwd=repository.path)
    if shallow != "false":
        return remote, "unknown", "Local history is shallow; divergence cannot be established."
    return remote, "diverged", "Neither commit is an ancestor of the other in local history."


def plan(
    runner: CommandRunner, repository: Repository, requested_version: str | None
) -> dict[str, object]:
    """Return a read-only patch-release plan and collision evidence."""
    status = read_status(runner, repository)
    tag = _tag(requested_version) if requested_version else status.next_patch
    if tuple(map(int, tag[1:].split("."))) <= tuple(
        map(int, status.latest_published[1:].split("."))
    ):
        raise ReleaseError("new version must be newer than the latest verified published release")
    return {
        "status": asdict(status),
        "planned_tag": tag,
        "final_tag_exists": _ref_exists(runner, repository, f"refs/tags/{tag}")
        or _remote_tag_exists(runner, repository, tag),
        "staging_tag_exists": _remote_tag_exists(runner, repository, f"release-staging/{tag}"),
        "commands": [
            "make check",
            "make release-check",
            f"git tag -s -a {tag}",
            f"git push origin <signed-tag-object>:refs/tags/release-staging/{tag}",
            "gh workflow run 'Create Platform Release Tag' ...",
        ],
        "note": "No final-tag pushes, automatic retries, client adoption, or cluster access.",
    }


def _target_tag(runner: CommandRunner, repository: Repository, prompt: Prompt | None = None) -> str:
    """Prefer pending release PRs over checkout VERSION; never guess between pending targets."""
    prs = sources._release_prs(runner, repository, "open")
    pending = list(dict.fromkeys(pr["headRefName"].removeprefix("release/") for pr in prs))
    current = _tag(_checked(runner, ("git", "show", "HEAD:VERSION"), cwd=repository.path))
    if prompt is not None:
        choices = list(dict.fromkeys([*pending, current, _latest(runner, repository)]))
        return _choose(prompt, "Release target (pending PRs first)", choices)
    if len(pending) > 1:
        raise ReleaseError("multiple pending releases; pass --tag: " + ", ".join(pending))
    return _tag(pending[0]) if pending else current


def inspect_progress(
    runner: CommandRunner,
    repository: Repository,
    requested_tag: str | None = None,
) -> dict[str, object]:
    """Report exact local and remote state without attempting repairs or retries."""
    tag = _tag(requested_tag) if requested_tag else _target_tag(runner, repository)
    status = read_status(runner, repository, tag)
    local = ""
    signed_commit = ""
    if _ref_exists(runner, repository, f"refs/tags/{status.tag}"):
        local = _checked(
            runner, ("git", "rev-parse", f"refs/tags/{status.tag}^{{tag}}"), cwd=repository.path
        )
        _checked(
            runner,
            ("bash", "scripts/verify_release_tag.sh", status.tag, status.tag),
            cwd=repository.path,
        )
        signed_commit = _checked(
            runner, ("git", "rev-parse", f"refs/tags/{status.tag}^{{commit}}"), cwd=repository.path
        )
    final = _remote_ref(runner, repository, f"refs/tags/{status.tag}")
    staged = _remote_ref(runner, repository, f"refs/tags/release-staging/{status.tag}")
    if local and any(remote and remote != local for remote in (final, staged)):
        raise ReleaseError(
            "local and remote tag objects differ; stop, do not overwrite or delete refs"
        )
    run_filter = (
        ("--commit", signed_commit, "--branch", tag)
        if signed_commit
        else ("--branch", f"release/{tag}")
    )
    runs = json.loads(
        _gh(
            runner,
            repository,
            "run",
            "list",
            *run_filter,
            "--limit",
            "100",
            "--json",
            "databaseId,workflowName,headSha,headBranch,event,status,conclusion,url",
        )
    )
    publication_runs = json.loads(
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
            "databaseId,status,conclusion,url",
        )
    )
    creation_runs = json.loads(
        _gh(
            runner,
            repository,
            "run",
            "list",
            "--workflow",
            "create-release-tag.yaml",
            "--event",
            "workflow_dispatch",
            "--branch",
            repository.default_branch,
            "--limit",
            "20",
            "--json",
            "databaseId,headSha,headBranch,status,conclusion,url",
        )
    )
    prs = sources._release_prs(runner, repository, "all", status.tag)
    for pr in prs:
        pr["checks_state"] = _pr_checks_state(runner, repository, pr)
    releases = json.loads(
        _checked(
            runner,
            (
                "gh",
                "api",
                f"repos/{repository.slug}/releases",
                "--paginate",
                "--slurp",
            ),
        )
    )
    published = [
        release for page in releases for release in page if release.get("tag_name") == status.tag
    ]
    exact = [
        run
        for run in runs
        if signed_commit
        and run.get("headSha") == signed_commit
        and run.get("headBranch") == tag
        and run.get("workflowName") == "Verify Platform Release"
        and run.get("event") == "push"
    ]
    verifier = "not found" if signed_commit else "unknown (local signed tag missing)"
    if exact:
        verifier = exact[0].get("conclusion") or exact[0].get("status") or "unknown"
    release_state = _release_state(published)
    return {
        "status": asdict(status),
        "local_signed_object": local,
        "local_signed_commit": signed_commit,
        "remote_final_object": final,
        "remote_staged_object": staged,
        "release_prs": prs,
        "workflow_runs": runs,
        "publication_runs_uncorrelated": publication_runs,
        "tag_creation_runs_uncorrelated": creation_runs,
        "tag_creation_run_guidance": (
            "Candidate runs only: verify tag, tag_object and target_commit inputs against "
            "the inspected signed identity before attributing a run or authorizing a retry."
        ),
        "github_release": published,
        "release_state": release_state,
        "release_url": published[0].get("html_url", "") if published else "",
        "verifier_status": verifier,
        "next_action": (
            _pr_next_action(prs)
            if release_state == "missing" and not any((local, final, staged))
            else _next_action(release_state, local, final, staged)
        ),
    }


@dataclass(frozen=True)
class _CheckRun:
    run_id: int
    head: str
    status: str
    conclusion: str | None


def _ci_state(
    runner: CommandRunner, repo: Repository, commit: str
) -> Literal["unknown", "pending", "failed", "passing"]:
    """Use only the latest GitHub Actions aggregate for the exact reviewed SHA."""
    if not sources.SHA_PATTERN.fullmatch(commit):
        raise ReleaseError("Required CI needs an exact commit")
    pages = json.loads(
        _checked(
            runner,
            (
                "gh",
                "api",
                f"repos/{repo.slug}/commits/{commit}/check-runs",
                "--paginate",
                "--slurp",
            ),
        )
    )
    if not isinstance(pages, list):
        raise ReleaseError("invalid Required CI response")
    runs = [run for page in pages for run in _check_runs(page)]
    latest = max(runs, key=lambda run: run.run_id, default=None)
    if latest is None or latest.head != commit:
        return "unknown"
    if latest.status != "completed":
        return "pending"
    if latest.conclusion == "success":
        return "passing"
    return "failed" if latest.conclusion else "unknown"


def _check_runs(page: object) -> list[_CheckRun]:
    if not isinstance(page, dict) or not isinstance(page.get("check_runs"), list):
        raise ReleaseError("invalid Required CI page")
    checks: list[_CheckRun] = []
    for row in page["check_runs"]:
        if not isinstance(row, dict):
            raise ReleaseError("invalid Required CI check")
        app = row.get("app")
        if (
            row.get("name") != "Required CI"
            or not isinstance(app, dict)
            or app.get("slug") != "github-actions"
        ):
            continue
        run_id, head = row.get("id"), row.get("head_sha")
        status, conclusion = row.get("status"), row.get("conclusion")
        if (
            type(run_id) is not int
            or not isinstance(head, str)
            or not isinstance(status, str)
            or not isinstance(conclusion, str | None)
        ):
            raise ReleaseError("invalid Required CI identity or state")
        checks.append(_CheckRun(run_id, head, status, conclusion))
    return checks


def require_ci(runner: CommandRunner, repo: Repository, commit: str) -> None:
    """Reject missing, stale, pending or failed evidence before publication."""
    if _ci_state(runner, repo, commit) != "passing":
        raise ReleaseError("Required CI has not passed at the exact reviewed commit")


def _pr_checks_state(runner: CommandRunner, repo: Repository, pr: dict[str, Any]) -> str:
    """Correlate required checks with the observed PR head, failing closed on races."""
    result = runner.run(
        (
            "gh",
            "pr",
            "checks",
            str(pr["number"]),
            "--repo",
            repo.slug,
            "--required",
            "--json",
            "name,bucket,link",
        ),
        cwd=repo.path,
    )
    checks = json.loads(result.stdout) if result.stdout.strip() else []
    state = _ci_state(runner, repo, pr["headRefOid"])
    current = sources._release_prs(runner, repo, "all", pr["headRefName"].removeprefix("release/"))
    if not any(
        p["number"] == pr["number"]
        and p.get("headRefOid") == pr["headRefOid"]
        and p.get("state") == pr.get("state")
        and p.get("isDraft") == pr.get("isDraft")
        for p in current
    ):
        return "unknown (PR changed; refresh status)"
    if state == "unknown":
        return "unknown"
    if any(c.get("bucket") in ("fail", "cancel") for c in checks) or state == "failed":
        return "failed"
    if (
        result.returncode == 8
        or any(c.get("bucket") == "pending" for c in checks)
        or state == "pending"
    ):
        return "pending"
    if (
        result.returncode == 0
        and checks
        and all(c.get("bucket") in ("pass", "skipping") for c in checks)
    ):
        return "passing"
    return "unknown"


def _pr_next_action(prs: list[dict[str, Any]]) -> str:
    """Give one next action without treating green CI as release-file validation."""
    opened = [pr for pr in prs if pr.get("state") == "OPEN"]
    if len(opened) > 1:
        return "Select a release with --tag before continuing."
    if opened:
        pr = opened[0]
        url = pr.get("url") or f"PR #{pr['number']}"
        checks = pr.get("checks_state", "unknown")
        if checks == "failed":
            return f"3. Check: fix failed checks for {url}; green CI alone does not check notes."
        if pr.get("isDraft"):
            return (
                f"3. Check, then 4. Merge: choose Ready for review at {url}; wait for green checks."
            )
        if checks == "pending":
            return f"4. Merge: wait for green checks at {url}; do not merge yet."
        if checks == "passing":
            return (
                "4. Merge: after 3. Check passes and required reviews are resolved, "
                f"merge at {url}."
            )
        return f"Refresh checks at {url}; their current result could not be verified."
    merged = [pr for pr in prs if pr.get("state") == "MERGED"]
    if merged:
        if len(merged) != 1 or merged[0].get("checks_state") != "passing":
            return "Resolve or refresh the merged PR checks before 5. Publish."
        return "5. Publish: the release PR is merged; publishing requires your confirmation."
    return "1. Prepare: create a release draft."


def _release_state(releases: list[dict[str, Any]]) -> str:
    """Describe publication existence without claiming correlated workflow verification."""
    if not releases:
        return "missing"
    release = releases[0]
    if release.get("draft") is True:
        return "draft"
    if release.get("draft") is False and release.get("prerelease") is False:
        return "published"
    return "prerelease" if release.get("prerelease") is True else "unknown"


def _next_action(state: str, local: str, final: str, staged: str) -> str:
    """Guide inspection from observed evidence, never from guessed approval state."""
    if state == "published":
        return "Release is published; do not republish or move its tag. " + (
            "Use continue only if artifact-correlated pipeline verification is needed."
            if local and final
            else "Signed final-tag evidence is incomplete; inspect diagnostics "
            "and obtain missing refs separately."
        )
    if final:
        return (
            "Final tag exists; never recreate or move it. Inspect exact-tag verification and "
            f"{state} publication with diagnostics; use continue to recheck. "
            "Tag presence alone does not establish pending approval."
        )
    if local or staged:
        return (
            "Partial signed/staged state: inspect Create Platform Release Tag runs manually. "
            "Do not rerun publish, overwrite, delete, or restage automatically."
        )
    if state != "missing":
        return "Release metadata exists without a final tag; inspect diagnostics before publishing."
    return "Complete and merge the release PR through repository checks, then publish."
