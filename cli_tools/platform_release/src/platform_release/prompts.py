"""Collect explicit terminal choices and bind authorization to a release target."""

from __future__ import annotations

from collections.abc import Sequence
from typing import Protocol, cast

import questionary

from platform_release.sources import ReleaseError, Repository


class Prompt(Protocol):
    """Define the interactive input boundary."""

    def ask(self, message: str) -> str:
        """Return an operator response to a prompt."""


class TerminalPrompt:
    """Read one line of input from the operator terminal."""

    def ask(self, message: str) -> str:
        """Prompt the operator and return their stripped response."""
        response = questionary.text(message).ask()
        if not isinstance(response, str):
            raise ReleaseError("cancelled")
        return cast(str, response).strip()


def _confirm(
    prompt: Prompt,
    action: str,
    repository: Repository,
    tag: str,
    target: str,
    supplied: str | None = None,
) -> None:
    """Bind operator authorization to repository, version and exact commit."""
    expected = f"{action} {repository.slug} {tag} {target}"
    if action == "PREPARE" and supplied is None:
        message = f"Create draft release PR for {repository.slug} {tag} from {target}?"
        accepted = (
            questionary.confirm(message, default=False).ask() is True
            if isinstance(prompt, TerminalPrompt)
            else prompt.ask(f"{message} [yes/No]: ") == "yes"
        )
        if not accepted:
            raise ReleaseError(
                "preparation confirmation declined or cancelled; no mutation authorized"
            )
        return
    if (supplied if supplied is not None else prompt.ask(f"Type exactly {expected}: ")) != expected:
        raise ReleaseError("confirmation did not match; no mutation authorized")


def _choose(prompt: Prompt, message: str, choices: Sequence[str]) -> str:
    """Select one explicit option, with the conservative first entry as default."""
    if isinstance(prompt, TerminalPrompt):
        response = questionary.select(message, choices=list(choices), default=choices[0]).ask()
    else:
        response = prompt.ask(f"{message}: {', '.join(choices)} [{choices[0]}]: ") or choices[0]
    if not isinstance(response, str) or response not in choices:
        raise ReleaseError("selection cancelled or invalid")
    return response
