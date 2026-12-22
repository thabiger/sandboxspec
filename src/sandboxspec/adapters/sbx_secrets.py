"""Native ``sbx secret ls --json`` read-only metadata adapter.

The adapter owns argv and process execution only; secret-scope warning rules
live in :mod:`sandboxspec.domain.verification`.
"""

from __future__ import annotations

from sandboxspec.domain.operations import CommandFailureMode, CommandOptions
from sandboxspec.services.ports import CommandResultView, CommandRunner


class SbxSecretGateway:
    """Read-only native custom secret metadata command gateway for one runner."""

    def __init__(self, runner: CommandRunner) -> None:
        """Bind the gateway to a trusted native command runner."""
        self._runner = runner

    def read_secret_metadata(self) -> CommandResultView:
        """Run the native read-only custom secret listing and return its result."""
        return self._runner.run(
            ["sbx", "secret", "ls", "--json"],
            options=CommandOptions(failure_mode=CommandFailureMode.RETURN),
        )
