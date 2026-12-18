"""Provide a fail-closed command line interface for platform release workflows."""

from __future__ import annotations

import argparse
import json
import re
import sys
import time
from collections.abc import Callable, Sequence
from dataclasses import asdict
from datetime import date
from pathlib import Path
from typing import Any, cast

import questionary

from platform_release import evidence, sources
from platform_release.commands import CommandRunner, SubprocessRunner
from platform_release.evidence import Status, _target_tag, plan
from platform_release.prompts import Prompt, TerminalPrompt, _choose, _confirm
from platform_release.publication import continue_release, publish
from platform_release.sources import (
    SHA_PATTERN,
    ReleaseError,
    Repository,
    StaleTargetError,
    _checked,
    _clean_target,
    _latest,
    _optional_prose,
    _remote_ref,
    _tag,
    next_patch,
)


def parse_arguments(arguments: Sequence[str] | None = None) -> argparse.Namespace:
    """Parse the platform-release command line."""
    parser = argparse.ArgumentParser(prog="platform-release")
    parser.add_argument("--base-repo", type=Path, required=True)
    parser.add_argument(
        "--reviewed-commit",
        help="Optional exact reviewed SHA; publication stops if its checkout changes.",
    )
    parser.add_argument("--json", action="store_true", dest="as_json")
    parser.add_argument("--worktree-root", type=Path, help="Parent for isolated release checkouts.")
    parser.add_argument(
        "--verbose",
        action="store_true",
        help="Show live validation output as well as private logs.",
    )
    parser.add_argument(
        "--allow-local-preparation",
        action="store_true",
        help="Authorize origin fetch and isolated worktree creation without a local prompt.",
    )
    commands = parser.add_subparsers(dest="command")
    commands.add_parser("guide", help="Show the five release steps.")
    for name in ("status", "continue", "merge"):
        command = commands.add_parser(
            name, help="Inspect a release; continue waits for final publication."
        )
        command.add_argument("--tag", help="Exact release target, independent of checkout VERSION.")
        views = command.add_mutually_exclusive_group()
        views.add_argument(
            "--diagnostics", action="store_true", help="Show full inspection details."
        )
        views.add_argument(
            "--changelog", action="store_true", help="Show the GitHub Release notes."
        )
    check = commands.add_parser(
        "check", help="Check an open release PR and offer confirmed release-file corrections."
    )
    targets = check.add_mutually_exclusive_group()
    targets.add_argument("--tag", help="Select the open release PR for this exact tag.")
    targets.add_argument("--pr", type=int, help="Select a same-repository open release PR number.")
    notes = commands.add_parser(
        "finish-notes",
        help="Guide release prose in a separate worktree, then optionally update its PR.",
    )
    notes_targets = notes.add_mutually_exclusive_group()
    notes_targets.add_argument("--tag")
    notes_targets.add_argument("--pr", type=int)
    parser.add_argument(
        "--public-check",
        type=Path,
        help="Trusted public-pr-check executable; otherwise discover it above --base-repo.",
    )
    plan = commands.add_parser("plan", help="Preview a patch release without mutation.")
    plan.add_argument("--version", help="Strict release version, with or without v.")
    prepare = commands.add_parser(
        "prepare", help="Explicitly dispatch Base's Prepare Release PR workflow."
    )
    prepare.add_argument(
        "--version", help="Strict release version; default is next published patch."
    )
    prepare.add_argument("--release-date", default=date.today().isoformat())
    prepare.add_argument("--summary", required=True)
    prepare.add_argument("--confirm", help="Exact phrase: PREPARE OWNER/REPO vX.Y.Z COMMIT")
    publish = commands.add_parser(
        "publish", help="Stage a signed tag and dispatch Base's publication flow."
    )
    publish.add_argument("--tag", required=True, help="Strict release tag, including v.")
    publish.add_argument("--confirm", help="Exact phrase: PUBLISH OWNER/REPO vX.Y.Z COMMIT")
    publish.add_argument("--signing-public-key", type=Path, default=_default_public_key())
    return parser.parse_args(arguments)


def _default_public_key() -> Path:
    """Return the approved release signer's bundled public key."""
    return Path(__file__).resolve().parent / "release-signing.pub"


def _validate_prepare_arguments(args: argparse.Namespace) -> str:
    """Validate Base workflow inputs before dispatching the workflow."""
    tag = _tag(args.version)
    if re.fullmatch(r"\d{4}-\d{2}-\d{2}", args.release_date) is None:
        raise ReleaseError("release date must use YYYY-MM-DD")
    try:
        date.fromisoformat(args.release_date)
    except ValueError as error:
        raise ReleaseError("release date must use YYYY-MM-DD") from error
    return tag


def prepare(
    runner: CommandRunner,
    repository: Repository,
    args: argparse.Namespace,
    prompt: Prompt | None = None,
) -> str:
    """Explicitly dispatch the existing Base preparation workflow."""
    args.version = args.version or next_patch(_latest(runner, repository))
    tag = _validate_prepare_arguments(args)
    proposal = plan(runner, repository, tag)
    if proposal["final_tag_exists"] or proposal["staging_tag_exists"]:
        raise ReleaseError("release tag collision; inspect status instead of preparing again")
    latest = cast(str, cast(dict[str, object], proposal["status"])["latest_published"])
    if _remote_ref(runner, repository, f"refs/heads/release/{tag}"):
        raise ReleaseError("release branch already exists; continue its review, never overwrite it")
    if sources._release_prs(runner, repository, "open", tag):
        raise ReleaseError("release PR already exists; continue its review")
    _prepare_predecessor(runner, repository, latest)
    target = _clean_target(runner, repository)
    _show_prepare_preview(runner, repository, tag, latest, target, args.release_date, args.summary)
    _confirm(prompt or TerminalPrompt(), "PREPARE", repository, tag, target, args.confirm)
    if sources._repository(runner, repository.path) != repository:
        raise ReleaseError("repository identity changed before preparation")
    if _clean_target(runner, repository) != target:
        raise StaleTargetError("default branch changed while confirming")
    command = [
        "gh",
        "workflow",
        "run",
        "Prepare Release PR",
        "--repo",
        repository.slug,
        "--ref",
        repository.default_branch,
        "-f",
        f"version={tag.removeprefix('v')}",
        "-f",
        "preparation_mode=successor",
        "-f",
        f"release_date={args.release_date}",
        "-f",
        f"summary={args.summary}",
        "-f",
        "stable_upgrade=supported",
        "-f",
        "upgrades_from_alpha_revisions=",
        "-f",
        "recovery=forward-fix",
        "-f",
        f"previous_tag={latest}",
    ]
    _checked(runner, command)
    return (
        f"Dispatched Prepare Release PR for {tag}. "
        "Next: 2. Review notes (finish-notes), then 3. Check (check). "
        "Merge the reviewed release PR on GitHub before "
        "5. Publish (publish). Use Release status to inspect the PR once available."
    )


def _prepare_predecessor(runner: CommandRunner, repository: Repository, previous_tag: str) -> None:
    """Delegate reachable-tag selection to Base and reject unfinished release state."""
    current = _tag(_checked(runner, ("git", "show", "HEAD:VERSION"), cwd=repository.path))
    if previous_tag != current:
        raise ReleaseError(
            f"HEAD VERSION is {current}, not predecessor {previous_tag}; "
            "an unpublished release may be pending. Use continue --tag before preparing."
        )
    pending = _target_tag(runner, repository)
    if pending != previous_tag:
        raise ReleaseError(
            f"pending release {pending}; use continue --tag {pending} before preparing another"
        )
    reachable = _checked(
        runner,
        (
            "uv",
            "run",
            "--frozen",
            "python",
            "-c",
            "import runpy; "
            "print(runpy.run_path('scripts/platform_release.py')['latest_release_tag']())",
        ),
        cwd=repository.path,
    )
    if previous_tag != reachable:
        raise ReleaseError(
            f"predecessor must be Base's latest release reachable from HEAD: {reachable}"
        )


def _unreleased_notes(changelog: str, section: str = "Unreleased") -> str:
    """Extract one changelog section, ignoring headings inside fenced code."""
    notes: list[str] | None = None
    fence = ""
    for line in changelog.splitlines():
        marker = re.match(r"^ {0,3}(`{3,}|~{3,})(.*)$", line)
        if fence:
            if re.fullmatch(
                r" {0,3}" + re.escape(fence[0]) + "{" + str(len(fence)) + r",}\s*", line
            ):
                fence = ""
        elif marker:
            fence = marker[1]
        elif re.match(r"^##\s+", line):
            if notes is not None:
                break
            if re.fullmatch(r"##\s+\[" + re.escape(section) + r"\](?:\s+.*)?", line):
                notes = []
            continue
        if notes is not None:
            notes.append(line)
    if notes is None:
        return f"{section} section is missing; no release notes available."
    return "\n".join(notes).strip() or f"{section} section is empty; no release notes available."


def _show_prepare_preview(
    runner: CommandRunner,
    repository: Repository,
    tag: str,
    previous: str,
    target: str,
    release_date: str,
    summary: str,
) -> None:
    """Show the proposed draft and notes from its exact observed source commit."""
    changelog = _optional_prose(runner, repository, target, "CHANGELOG.md")
    print(
        f"\nPrepare release PR: {repository.slug} | {tag}\n"
        f"Latest verified published predecessor: {previous}\n"
        f"Release date: {release_date}\n"
        f"Summary: {summary}\n"
        f"Source target SHA ({repository.default_branch}): {target}\n"
        f"\n## [Unreleased]\n\n{_unreleased_notes(changelog)}\n\n"
        "This dispatch creates a draft release PR; it does not sign, publish, or deploy.\n"
        f"The workflow uses {repository.default_branch} when it runs; "
        "review the included changes in the draft."
    )


def _render(
    value: object, as_json: bool, *, diagnostics: bool = False, changelog: bool = False
) -> str:
    """Render JSON for automation or a compact human-readable result."""
    if as_json:
        return json.dumps(value, indent=2, sort_keys=True)
    if isinstance(value, Status):
        return "\n".join(f"{key}: {item}" for key, item in asdict(value).items())
    if isinstance(value, dict):
        report = cast(dict[str, Any], value)
        if diagnostics:
            sections = [_render_summary(report), "\nDiagnostics (candidate runs are uncorrelated):"]
            for key in (
                "status",
                "release_prs",
                "workflow_runs",
                "publication_runs_uncorrelated",
                "tag_creation_runs_uncorrelated",
                "tag_creation_run_guidance",
            ):
                sections.append(f"\n{key}:\n{json.dumps(report[key], indent=2, sort_keys=True)}")
            metadata = [
                {k: v for k, v in r.items() if k != "body"} for r in report["github_release"]
            ]
            sections.append(
                f"\nGitHub Release metadata:\n{json.dumps(metadata, indent=2, sort_keys=True)}"
            )
            return "\n".join(sections)
        if changelog:
            releases = cast(list[dict[str, str]], report["github_release"])
            return "\n\n".join(r.get("body") or "No release notes." for r in releases) or (
                "No GitHub Release changelog available for this target."
            )
        return _render_summary(report)
    return str(value)


def _render_summary(report: dict[str, Any]) -> str:
    """Render an allowlisted human summary, excluding API payloads and diagnostics."""
    status = report["status"]
    lines = [
        f"{status['repository']} | {status['tag']}",
        f"Local checkout: {status['head_sync']} (not the source of a pending release PR).",
        "Prepare and Publish use a separate checkout; your local files stay untouched.",
        f"Latest verified published tag: {status['latest_published']}; "
        f"next patch: {status['next_patch']}",
    ]
    if "planned_tag" in report:
        lines.extend(
            [
                f"Planned tag: {report['planned_tag']}",
                f"Final tag collision: {report['final_tag_exists']}; "
                f"staging collision: {report['staging_tag_exists']}",
                *report["commands"],
                report["note"],
            ]
        )
        return "\n".join(lines)
    local = report["local_signed_object"]
    for pr in report["release_prs"]:
        if pr.get("url"):
            lines.append(f"Release PR: {pr['url']}")
        state = (
            "ready for review" if pr.get("state") == "OPEN" else pr.get("state", "unknown").lower()
        )
        lines.append(
            f"PR: {'draft' if pr.get('isDraft') else state}; "
            f"checks: {pr.get('checks_state', 'unknown')}; "
            f"commit: {pr.get('headRefOid', 'unknown')}"
        )
    lines.extend(
        [
            f"GitHub Release: {report['release_state']}",
            f"Release URL: {report['release_url'] or 'none'}",
            f"Local signed object: {local or 'missing'}"
            + (" (signature verified)" if local else ""),
            f"Signed commit: {report['local_signed_commit'] or 'unknown'}",
        ]
    )
    for label, key in (
        ("Remote final", "remote_final_object"),
        ("Remote staging", "remote_staged_object"),
    ):
        obj = report[key]
        trust = (
            "matches verified local signed object"
            if obj and local == obj
            else "not verified locally"
        )
        lines.append(f"{label}: {obj} ({trust})" if obj else f"{label}: missing")
    lines.extend(
        [
            f"Release verification: {report['verifier_status']}",
            "Publication verification: "
            + (
                "verified"
                if report.get("publication_verified")
                else "not checked by status. Use Publication progress (continue) to verify "
                "the completed workflow; older verification records may have expired."
            ),
            f"Next: {report['next_action']}",
            "Views: status --diagnostics (full details), status --changelog, or --json status.",
        ]
    )
    return "\n".join(lines)


GUIDE = """Release guide
1. Prepare: create a release draft.
2. Review notes: keep or edit the notes and upgrade instructions.
3. Check: update outdated release files if needed, then run all checks.
4. Merge: open the release PR on GitHub, mark Ready for review, wait for green checks,
   resolve required reviews, then merge on GitHub.
5. Publish: sign and publish the merged release after confirmation.

Nothing merges automatically. Publishing does not deploy to a cluster.
"""


def _interactive_command(prompt: Prompt) -> str:
    """Offer the release lifecycle without defaulting to a mutation."""
    choices = [
        questionary.Separator("Release Steps"),
        questionary.Choice("1. Prepare", value="prepare"),
        questionary.Choice("2. Review notes", value="finish-notes"),
        questionary.Choice("3. Check", value="check"),
        questionary.Choice("4. Merge on GitHub", value="merge"),
        questionary.Choice("5. Publish", value="publish"),
        questionary.Separator("\nInformation"),
        questionary.Choice("Release status", value="status"),
        questionary.Choice("Changelog", value="changelog"),
        questionary.Choice("Preview next release", value="plan"),
        questionary.Choice("Publication progress", value="continue"),
        questionary.Choice("Diagnostics", value="diagnostics"),
        questionary.Choice("Exit", value="quit"),
    ]
    if isinstance(prompt, TerminalPrompt):
        choice = questionary.select(
            "Platform release action",
            choices=choices,
            default="status",
        ).ask()
        if not isinstance(choice, str):
            raise ReleaseError("cancelled")
        return choice
    return (
        prompt.ask(
            "\n".join(
                f"{choice.title}:"
                if isinstance(choice, questionary.Separator)
                else f"  {choice.title} ({choice.value})"
                for choice in choices
            )
            + "\nEnter action ID [status]: "
        )
        or "status"
    )


def _wizard(
    args: argparse.Namespace, runner: CommandRunner, repository: Repository, prompt: Prompt
) -> None:
    """Collect release prose and version, leaving policy evidence to the release PR."""
    args.version = None
    if args.command == "prepare":
        latest = _latest(runner, repository)
        suggested = next_patch(latest)
        args.version = prompt.ask(f"Version [{suggested}], or custom strict SemVer: ") or suggested
        args.release_date = (
            prompt.ask(f"Release date [{date.today().isoformat()}]: ") or date.today().isoformat()
        )
        args.summary = prompt.ask("Release summary: ")
        args.confirm = None
    elif args.command in ("status", "continue", "merge"):
        args.tag = _target_tag(runner, repository, prompt)
    elif args.command == "publish":
        args.tag = _tag(prompt.ask("Reviewed release version (vX.Y.Z): "))
        args.confirm = None
        args.signing_public_key = _default_public_key()


def _select_check_pr(
    runner: CommandRunner, repository: Repository, args: argparse.Namespace, prompt: Prompt | None
) -> dict[str, Any]:
    """Select an open owned release PR, never falling back to checkout VERSION."""
    tag = _tag(args.tag) if getattr(args, "tag", None) else None
    prs = sources._release_prs(runner, repository, "open", tag)
    prs = [pr for pr in prs if pr.get("state") == "OPEN"]
    if getattr(args, "pr", None) is not None:
        prs = [pr for pr in prs if pr["number"] == args.pr]
    if not prs:
        raise ReleaseError(
            "no matching open same-repository release PR targeting the default branch; "
            "inspect Release status, prepare a draft separately, or select check --tag/--pr. "
            "The original checkout was not validated."
        )
    choices = {
        f"{pr['headRefName'].removeprefix('release/')} | PR #{pr['number']}": pr for pr in prs
    }
    if len(prs) > 1:
        if prompt is None:
            raise ReleaseError(
                "multiple release PRs; select check --tag or --pr: " + ", ".join(choices)
            )
        pr = choices[_choose(prompt, "Release PR to validate", list(choices))]
    else:
        pr = prs[0]
    if (
        not SHA_PATTERN.fullmatch(pr.get("headRefOid", ""))
        or type(pr.get("number")) is not int
        or pr["number"] <= 0
    ):
        raise ReleaseError("invalid release PR identity")
    return pr


def check_release(runner: CommandRunner, repository: Repository, pr: dict[str, Any]) -> None:
    """Validate the exact selected PR and preserve canonical failures, including TODOs."""
    target = pr["headRefOid"]
    tag = pr["headRefName"].removeprefix("release/")
    _clean_target(runner, repository, target)
    version = _checked(runner, ("git", "show", "HEAD:VERSION"), cwd=repository.path)
    if version != tag.removeprefix("v"):
        raise ReleaseError(
            f"selected {tag} does not match PR VERSION {version}; no checks executed"
        )
    print(
        f"Validate {tag} | PR #{pr['number']} | https://github.com/{repository.slug}/pull/{pr['number']}\n"
        f"SHA: {target}\nWorktree: {repository.path}"
    )
    changelog = _optional_prose(runner, repository, "HEAD", "CHANGELOG.md")
    print(f"\nCHANGELOG.md [{version}]\n{_unreleased_notes(changelog, version)}")
    evidence = [
        _unreleased_notes(changelog, version),
        _optional_prose(runner, repository, "HEAD", f"release/migrations/{tag}.md"),
        _checked(runner, ("git", "show", "HEAD:release/config.yaml"), cwd=repository.path),
    ]
    if any(re.search(r"\bTODO\b", text, re.IGNORECASE) for text in evidence):
        raise ReleaseError(
            "Release documentation is unfinished. Use 2. Review notes (finish-notes), "
            "review and upload the saved draft, then retry 3. Check. "
            "Full checks remain required."
        )
    sources._check_pr_head(runner, repository, pr)
    failures = run_checks(runner, repository)
    sources._check_pr_head(runner, repository, pr)
    _clean_target(runner, repository, target)
    if failures:
        raise ReleaseError("; ".join(failures))
    print(
        "Manual handoff: review and merge "
        f"https://github.com/{repository.slug}/pull/{pr['number']} "
        "with 4. Merge on GitHub: mark Ready for review, wait for green checks, "
        "and resolve required reviews. Then choose 5. Publish. "
        "Validation does not merge, sign, publish or deploy."
    )


def run_checks(runner: CommandRunner, repository: Repository) -> list[str]:
    """Run both canonical checks, retaining every ordinary failure and full private logs."""
    failures = []
    for command in (("make", "check"), ("make", "release-check")):
        print(f"\nRunning {' '.join(command)}", flush=True)
        started = time.monotonic()
        result = runner.run_live(command, cwd=repository.path)
        print(
            f"{'FAIL' if result.returncode else 'PASS'} {' '.join(command)} "
            f"({time.monotonic() - started:.1f}s)"
        )
        if result.returncode:
            failures.append(
                f"{' '.join(command)} failed (exit {result.returncode})"
                + (f": {result.stderr.strip()}" if result.stderr.strip() else "")
            )
    return failures


def _select_command(args: argparse.Namespace, prompt: Prompt, isatty: bool | None) -> bool:
    """Validate interactive mode before accessing any repository."""
    interactive = args.command is None
    if interactive:
        if not (sys.stdin.isatty() if isatty is None else isatty):
            raise ReleaseError("a command is required outside an interactive terminal")
        if args.as_json:
            raise ReleaseError("--json requires an explicit status or plan command")
        args.command = _interactive_command(prompt)
    if args.as_json and args.command not in ("status", "plan"):
        raise ReleaseError("--json is available only for read-only status and plan")
    if (
        args.command == "finish-notes"
        and isinstance(prompt, TerminalPrompt)
        and not (sys.stdin.isatty() if isatty is None else isatty)
    ):
        raise ReleaseError("finish-notes requires an interactive terminal for human judgments")
    if (
        args.command in ("prepare", "publish")
        and isinstance(prompt, TerminalPrompt)
        and not (sys.stdin.isatty() if isatty is None else isatty)
        and not (args.allow_local_preparation and args.confirm)
    ):
        raise ReleaseError(
            "noninteractive mutations require --allow-local-preparation and --confirm"
        )
    return interactive


def _prepare_check(
    args: argparse.Namespace,
    runner: CommandRunner,
    repository: Repository,
    prompt: Prompt,
    isatty: bool | None,
) -> Repository:
    """Authorize selected unmerged code and prepare only its isolated checkout."""
    can_prompt = not isinstance(prompt, TerminalPrompt) or (
        sys.stdin.isatty() if isatty is None else isatty
    )
    pr = _select_check_pr(runner, repository, args, prompt if can_prompt else None)
    if not args.allow_local_preparation:
        if not can_prompt:
            raise ReleaseError(
                "check requires --allow-local-preparation to fetch and execute "
                "trusted same-repository PR code"
            )
        if (
            prompt.ask(
                f"Trust and execute unmerged same-repository code for {pr['headRefName']} "
                f"PR #{pr['number']} at {pr['headRefOid']} from {repository.slug}? "
                "Fetch origin and create/reuse an isolated worktree "
                "(original files untouched)? [yes/no]: "
            )
            != "yes"
        ):
            raise ReleaseError("validation preparation declined; no code executed")
    args.selected_pr = pr
    if args.command == "finish-notes":
        from platform_release.notes import editable_checkout

        return editable_checkout(runner, repository, args.worktree_root, pr)
    return sources._release_checkout(runner, repository, args.worktree_root, pr=pr)


def _prepare_default_checkout(
    args: argparse.Namespace, runner: CommandRunner, repository: Repository, prompt: Prompt
) -> Repository:
    """Authorize routine default-branch fetch separately from publication or dispatch."""
    if (
        not args.allow_local_preparation
        and prompt.ask(
            f"Fetch {repository.slug} origin {repository.default_branch}/tags "
            "and create/reuse an isolated release worktree (original files untouched)? [yes/no]: "
        )
        != "yes"
    ):
        raise ReleaseError("local preparation declined")
    return sources._release_checkout(runner, repository, args.worktree_root)


def run_cli(  # noqa: C901 - Explicit lifecycle dispatch keeps mutation boundaries visible.
    arguments: Sequence[str] | None = None,
    *,
    runner: CommandRunner | None = None,
    prompt: Prompt | None = None,
    isatty: bool | None = None,
    sleep: Callable[[float], None] = time.sleep,
) -> int:
    """Run explicit commands once, returning to the menu after read-only actions."""
    args = parse_arguments(arguments)
    active_runner = runner or SubprocessRunner(verbose=args.verbose)
    active_prompt = prompt or TerminalPrompt()
    try:
        if args.command == "guide":
            print(GUIDE)
            return 0
        if args.command is None:
            print(GUIDE)
        while True:
            interactive = _select_command(args, active_prompt, isatty)
            if args.command == "quit":
                return 0
            repository = sources._repository(active_runner, args.base_repo)
            if args.command in ("check", "finish-notes"):
                repository = _prepare_check(args, active_runner, repository, active_prompt, isatty)
            if args.command in ("prepare", "publish"):
                repository = _prepare_default_checkout(
                    args, active_runner, repository, active_prompt
                )
            if interactive:
                args.diagnostics = args.command == "diagnostics"
                args.changelog = args.command == "changelog"
                if args.diagnostics or args.changelog:
                    args.command = "status"
                _wizard(args, active_runner, repository, active_prompt)
            _execute(args, active_runner, repository, active_prompt, sleep)
            if not interactive or args.command in ("prepare", "publish"):
                return 0
            # Discard every previous action's inputs before displaying a new menu.
            args = parse_arguments(arguments)
    except KeyboardInterrupt:
        print("Validation cancelled.", file=sys.stderr)
        return 130
    except (
        ReleaseError,
        ValueError,
        TypeError,
        KeyError,
        OSError,
        EOFError,
    ) as error:
        print(f"ERROR: {error}", file=sys.stderr)
        return 1


def _execute(
    args: argparse.Namespace,
    runner: CommandRunner,
    repository: Repository,
    prompt: Prompt,
    sleep: Callable[[float], None],
) -> None:
    """Execute one selected action without replaying it on menu return."""
    if args.command in ("status", "continue", "merge"):
        report = (
            evidence.inspect_progress(runner, repository, args.tag)
            if args.command in ("status", "merge")
            else continue_release(runner, repository, args.tag, sleep)
        )
        print(_render(report, args.as_json, diagnostics=args.diagnostics, changelog=args.changelog))
        if args.command == "merge":
            print(
                "On the release PR above: Ready for review, wait for green checks, "
                "resolve required reviews, then merge on GitHub. No merge was performed."
            )
    elif args.command == "plan":
        print(_render(plan(runner, repository, args.version), args.as_json))
    elif args.command in ("prepare", "publish"):
        for attempt in range(3):
            try:
                _require_reviewed_commit(args, runner, repository)
                result = (
                    prepare(runner, repository, args, prompt)
                    if args.command == "prepare"
                    else publish(runner, repository, args, sleep, prompt)
                )
                print(result)
                break
            except StaleTargetError:
                if args.confirm is not None or attempt == 2:
                    raise
                print("Remote tip changed; revalidating before requesting a fresh confirmation.")
                repository = sources._release_checkout(runner, repository, args.worktree_root)
    elif args.command == "check":
        from platform_release.notes import check_updates

        repository = check_updates(runner, repository, args, prompt)
        check_release(runner, repository, args.selected_pr)
        print("Full Base and pre-tag release checks passed.")
    elif args.command == "finish-notes":
        from platform_release.notes import finish_notes

        finish_notes(runner, repository, args, prompt)
    else:
        raise ReleaseError("unknown action; no mutation authorized")


def _require_reviewed_commit(
    args: argparse.Namespace, runner: CommandRunner, repository: Repository
) -> None:
    """Keep a caller-supplied publication target fixed across checkout preparation/retries."""
    expected = getattr(args, "reviewed_commit", None)
    if args.command != "publish" or expected is None:
        return
    actual = _checked(runner, ("git", "rev-parse", "HEAD"), cwd=repository.path)
    if not SHA_PATTERN.fullmatch(expected) or actual != expected:
        raise ReleaseError("publication checkout differs from the exact reviewed commit")


def main() -> None:
    """Run the console-script entry point."""
    raise SystemExit(run_cli())


if __name__ == "__main__":
    main()
