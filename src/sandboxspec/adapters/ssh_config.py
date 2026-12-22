"""Read-only ``ssh -G`` resolved-configuration inspection adapter.

Safety note: the adapter runs only the read-only ``ssh -G`` vector for the
derived sandbox SSH host and never starts a connection or tunnel.
"""

from __future__ import annotations

from sandboxspec.domain.operations import CommandFailureMode, CommandOptions
from sandboxspec.services.ports import (
    CommandRunner,
    SshConfigSnapshot,
)
from sandboxspec.services.ports import SshConfigGateway as SshConfigPort


def parse_ssh_config(stdout: str) -> dict[str, str]:
    """Parse ``ssh -G`` output into first-wins lowercase option values."""
    values: dict[str, str] = {}
    for line in stdout.splitlines():
        if " " in line:
            key, value = line.split(None, 1)
            values.setdefault(key.lower(), value)
    return values


class SshConfigAdapter(SshConfigPort):
    """Inspect the resolved SSH configuration for one derived sandbox host."""

    def __init__(self, runner: CommandRunner) -> None:
        """Bind the adapter to a trusted argv command runner."""
        self._runner = runner

    def inspect(self, sandbox_name: str) -> SshConfigSnapshot:
        """Run ``ssh -G`` for the sandbox host and return parsed option values."""
        result = self._runner.run(
            ["ssh", "-G", f"{sandbox_name}.sbx"],
            options=CommandOptions(failure_mode=CommandFailureMode.RETURN),
        )
        if result.returncode != 0:
            return SshConfigSnapshot(returncode=result.returncode, values={})
        return SshConfigSnapshot(
            returncode=result.returncode,
            values=parse_ssh_config(result.stdout),
        )


SshConfigGateway = SshConfigAdapter
