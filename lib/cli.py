"""Shared CLI helpers: confirmation binding, redacted output and error mapping."""

from __future__ import annotations

import os
import sys
from collections.abc import Callable, Sequence
from pathlib import Path
from typing import Any

from lib import config
from lib import plan as plan_model
from lib.errors import AppError, Cancelled, ExitCode
from lib.runner import Runner, redact_text
from lib.state import StateStore


def repo_root() -> Path:
    """Return the repository root directory."""
    return Path(__file__).resolve().parent.parent


def project_from_environment() -> str | None:
    """Return the PROJECT environment variable when set."""
    value = os.environ.get("PROJECT", "").strip()
    return value or None


def backup_from_environment() -> str | None:
    """Return the BACKUP environment variable when set."""
    value = os.environ.get("BACKUP", "").strip()
    return value or None


def build_state(root: Path | None = None) -> StateStore:
    """Create the runtime state store, refusing state inside the repository."""
    return StateStore(root, repo_root=repo_root())


def build_runner() -> Runner:
    """Create a trusted native command runner."""
    return Runner()


def load_platform() -> dict[str, Any]:
    """Load the trusted platform configuration."""
    return config.load_platform(repo_root())


def plan_hash(*parts: str) -> str:
    """Return a deterministic digest for reviewed plan inputs."""
    return plan_model.digest_for(*parts)


def print_plan(title: str, body: str, *, digest: str | None = None) -> None:
    """Print a redacted plan body and optional confirmation digest."""
    print(f"== {title} ==")
    print(redact_text(body.rstrip()))
    if digest:
        print(f"\nplan hash: {digest}")
        print(f"apply with: --confirm-hash {digest}")


def require_confirmation(
    *,
    digest: str,
    provided_hash: str | None,
    prompt: str,
    typed_value: str | None = None,
) -> None:
    """Bind a noninteractive apply to the exact reviewed plan, or ask interactively."""
    if provided_hash:
        if provided_hash != digest:
            raise Cancelled("confirmation hash does not match the current reviewed plan")
        return
    if not sys.stdin.isatty():
        raise Cancelled("interactive confirmation is unavailable; rerun with the exact --confirm-hash")
    print()
    print(redact_text(prompt))
    if typed_value:
        print(f"type this exact value to continue: {typed_value}")
        answer = input("> ").strip()
        if answer != typed_value:
            raise Cancelled("typed confirmation did not match")
        return
    answer = input(f"type the first 12 characters of plan hash {digest[:12]} to continue: ").strip()
    if answer != digest[:12]:
        raise Cancelled("plan hash confirmation did not match")


def run_cli(main: Callable[[Sequence[str] | None], int], argv: Sequence[str] | None = None) -> int:
    """Run a CLI entry point and map AppError to a stable exit code."""
    try:
        return int(main(list(argv) if argv is not None else None))
    except AppError as exc:
        print(f"error: {redact_text(str(exc))}", file=sys.stderr)
        return int(exc.exit_code)
    except KeyboardInterrupt:
        print("cancelled", file=sys.stderr)
        return int(ExitCode.CANCELLED)
