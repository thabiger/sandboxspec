"""Native ``sbx exec`` guest probing, command, OpenCode and archive gateway.

Safety note: commands are argv vectors with explicit user selection. Guest tar
extraction failure handling, ignored cleanup return codes and OpenCode token
shape scanning intentionally preserve documented legacy behavior.
"""

from __future__ import annotations

import json
import logging
from collections.abc import Sequence
from pathlib import Path, PurePosixPath
from typing import Any, cast

from sandboxspec.adapters.native_runner import Runner
from sandboxspec.domain.errors import (
    BackupError,
    CapabilityError,
    ConflictError,
    SecurityBlock,
)
from sandboxspec.domain.opencode import merge_json
from sandboxspec.domain.secrets import contains_token_shape, redact_text
from sandboxspec.domain.templates import (
    BootstrapPlan,
    BootstrapResult,
    GuestCommandResult,
    GuestInfo,
    guest_argv,
)
from sandboxspec.services.ports import GuestGateway

logger = logging.getLogger(__name__)

# Guest commands place temporary transfer files under the guest's fixed /tmp.
_GUEST_TMP_ROOT = PurePosixPath("/").joinpath("tmp")

_PROBE_SCRIPT = r"""
set -eu
echo "USER=$(id -un)"
echo "UID=$(id -u)"
echo "HOME=$HOME"
echo "PWD=$(pwd)"
echo "ARCH=$(uname -m)"
echo "OS_ID=$(. /etc/os-release && printf '%s' "${ID:-}")"
echo "OS_VERSION=$(. /etc/os-release && printf '%s' "${VERSION_ID:-}")"
echo "OS_PRETTY=$(. /etc/os-release && printf '%s' "${PRETTY_NAME:-}")"
echo "PYTHON=$(command -v python3 || true)"
echo "GO=$(command -v go || true)"
echo "DOCKER=$(command -v docker || true)"
echo "VIM=$(command -v vim || true)"
echo "GIT=$(command -v git || true)"
"""


def _parse_probe(sandbox: str, stdout: str) -> GuestInfo:
    values: dict[str, str] = {}
    for line in stdout.splitlines():
        if "=" in line:
            key, value = line.split("=", 1)
            values[key.strip()] = value.strip()
    if "USER" not in values or "ARCH" not in values:
        raise CapabilityError(f"could not probe guest {sandbox}: {redact_text(stdout)}")
    return GuestInfo(
        user=values.get("USER", ""),
        uid=values.get("UID", ""),
        home=values.get("HOME", ""),
        cwd=values.get("PWD", ""),
        arch=values.get("ARCH", ""),
        os_id=values.get("OS_ID", ""),
        os_version=values.get("OS_VERSION", ""),
        os_pretty=values.get("OS_PRETTY", ""),
        tools={
            "python3": values.get("PYTHON", ""),
            "go": values.get("GO", ""),
            "docker": values.get("DOCKER", ""),
            "vim": values.get("VIM", ""),
            "git": values.get("GIT", ""),
        },
    )


def _scan_for_secrets(text: str, where: str) -> None:
    if contains_token_shape(text):
        raise SecurityBlock(f"credential-shaped value in native OpenCode config: {where}")


def _session_ids(payload: object) -> list[str]:
    if not isinstance(payload, list):
        raise CapabilityError("unexpected OpenCode session list payload")
    ids: list[str] = []
    for item in cast("list[object]", payload):
        if isinstance(item, dict):
            record = cast("dict[str, object]", item)
            value = record.get("id") or record.get("sessionID") or record.get("session_id")
            if isinstance(value, str):
                ids.append(value)
    return ids


def _merge_existing_config(
    sandbox: str,
    guest_path: str,
    source_path: Path,
    desired: object,
    existing: GuestCommandResult,
) -> Path:
    if existing.returncode != 0 or not existing.stdout.strip():
        return source_path
    _scan_for_secrets(existing.stdout, f"{sandbox}:{guest_path}")
    try:
        current: object = json.loads(existing.stdout)
    except json.JSONDecodeError as exc:
        raise SecurityBlock(
            "existing guest OpenCode config is not valid JSON; refusing to overwrite it"
        ) from exc
    if not isinstance(current, dict):
        raise SecurityBlock("existing guest OpenCode config is not a JSON object")
    merged = merge_json(current, desired)
    merged_path = source_path.with_name("opencode-merged.json")
    merged_path.write_text(json.dumps(merged, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    merged_path.chmod(0o600)
    return merged_path


class SbxGuestGateway(GuestGateway):
    """Native guest probing, execution, OpenCode, session and archive gateway."""

    def __init__(self, runner: Runner) -> None:
        """Bind the gateway to a trusted native command runner."""
        self._runner = runner

    def probe(self, sandbox: str) -> GuestInfo:
        """Probe guest identity, OS, architecture and common tools."""
        result = self._runner.run(guest_argv(sandbox, ["/bin/sh", "-c", _PROBE_SCRIPT]))
        return _parse_probe(sandbox, result.stdout)

    def argv(self, sandbox: str, argv: Sequence[str], *, user: str = "agent") -> list[str]:
        """Build a native argv vector for executing a guest command."""
        return guest_argv(sandbox, argv, user=user)

    def run(self, sandbox: str, argv: Sequence[str], *, user: str = "agent") -> GuestCommandResult:
        """Run one argv command in the guest as the requested user."""
        command = guest_argv(sandbox, argv, user=user)
        result = self._runner.run(command, check=False)
        return GuestCommandResult(
            argv=tuple(command),
            returncode=result.returncode,
            stdout=result.stdout,
            stderr=result.stderr,
        )

    def run_bootstrap(self, sandbox: str, plan: BootstrapPlan) -> BootstrapResult:
        """Execute reviewed bootstrap commands and guest checks."""
        for command in plan.commands:
            self._runner.run(command)
        result = BootstrapResult(guest=plan.guest)
        for check in plan.checks:
            command = guest_argv(sandbox, check.argv)
            completed = self._runner.run(command)
            output = redact_text((completed.stdout or completed.stderr).strip())
            result.checks.append({"argv": " ".join(check.argv), "output": output[:500]})
        return result

    def diagnose_vim(self, sandbox: str) -> dict[str, str]:
        """Collect read-only Vim, PATH and alternatives diagnostics."""
        commands = {
            "command": "command -v vim || true",
            "dpkg": "dpkg -L vim 2>/dev/null | head -40 || true",
            "binaries": (
                "ls -l /usr/bin/vim.basic /usr/bin/vim /etc/alternatives/vim 2>/dev/null || true"
            ),
            "alternatives": "update-alternatives --display vim 2>/dev/null || true",
            "path": "printf '%s\\n' \"$PATH\"",
        }
        report: dict[str, str] = {}
        for name, script in commands.items():
            completed = self.run(sandbox, ["/bin/sh", "-c", script])
            report[name] = redact_text((completed.stdout or completed.stderr).strip())
        return report

    def read_opencode_config(self, sandbox: str) -> GuestCommandResult:
        """Read the guest agent OpenCode JSON config."""
        return self.run(sandbox, ["cat", "/home/agent/.config/opencode/opencode.json"])

    def deploy_opencode_config(self, sandbox: str, composed_path: str | Path) -> GuestCommandResult:
        """Merge, deploy and ownership-normalize guest OpenCode JSON."""
        guest_path = "/home/agent/.config/opencode/opencode.json"
        backup_path = guest_path + ".sandboxspec.bak"
        self.run(sandbox, ["mkdir", "-p", "/home/agent/.config/opencode"])
        self.run(sandbox, ["cp", "-p", guest_path, backup_path])
        desired = json.loads(Path(composed_path).read_text(encoding="utf-8"))
        existing = self.run(sandbox, ["cat", guest_path])
        source_path = _merge_existing_config(
            sandbox, guest_path, Path(composed_path), desired, existing
        )
        copy_result = self._runner.run(["sbx", "cp", str(source_path), f"{sandbox}:{guest_path}"])
        if copy_result.returncode != 0:
            raise ConflictError(f"native file copy failed: {redact_text(copy_result.stderr)}")
        # `sbx cp` can preserve a host-side owner that is not the guest agent user.
        # Normalize ownership and mode before reading back as the agent user.
        self.run(sandbox, ["chown", "agent:agent", guest_path], user="root")
        self.run(sandbox, ["chmod", "600", guest_path], user="root")
        read_back = self.run(sandbox, ["cat", guest_path])
        if read_back.returncode != 0:
            raise ConflictError("could not read back deployed OpenCode config")
        return read_back

    def list_sessions(self, sandbox: str, directory: str) -> list[str]:
        """List native OpenCode session IDs for a workspace."""
        result = self._runner.run(
            [
                "sbx",
                "exec",
                "--no-progress",
                "-w",
                directory,
                sandbox,
                "--",
                "opencode",
                "session",
                "list",
                "--format",
                "json",
            ]
        )
        try:
            payload: object = json.loads(result.stdout)
        except json.JSONDecodeError as exc:
            raise CapabilityError("could not parse OpenCode session list JSON") from exc
        return _session_ids(payload)

    def export_sessions(self, sandbox: str, directory: str, destination: str | Path) -> list[str]:
        """Export native OpenCode sessions into a private directory."""
        target = Path(destination)
        target.mkdir(parents=True, exist_ok=True, mode=0o700)
        exported: list[str] = []
        for session_id in self.list_sessions(sandbox, directory):
            result = self._runner.run(
                [
                    "sbx",
                    "exec",
                    "--no-progress",
                    "-w",
                    directory,
                    sandbox,
                    "--",
                    "opencode",
                    "session",
                    "export",
                    session_id,
                ]
            )
            path = target / f"session-{session_id}.json"
            path.write_text(result.stdout, encoding="utf-8")
            path.chmod(0o600)
            exported.append(session_id)
        logger.info("exported OpenCode sessions: sandbox=%s count=%d", sandbox, len(exported))
        return exported

    def import_sessions(self, sandbox: str, session_dir: str | Path) -> None:
        """Import exported OpenCode session files into the guest."""
        for session_file in sorted(Path(session_dir).glob("session-*.json")):
            remote = f"{_GUEST_TMP_ROOT}/{session_file.name}"
            copy = self._runner.run(
                ["sbx", "cp", str(session_file), f"{sandbox}:{remote}"],
                check=False,
            )
            if copy.returncode != 0:
                raise ConflictError(f"native session transfer failed: {session_file.name}")
            self.run(sandbox, ["opencode", "session", "import", remote])
            self.run(sandbox, ["rm", "-f", remote])

    def archive_workspace(
        self,
        sandbox: str,
        workspace: str,
        archive_path: str,
        excludes: Sequence[str],
    ) -> None:
        """Create a guest workspace tar archive with reviewed exclusions."""
        argv = ["tar", "-czf", archive_path, "-C", workspace]
        argv.extend(f"--exclude={exclude}" for exclude in excludes)
        argv.append(".")
        completed = self.run(sandbox, argv)
        if completed.returncode != 0:
            raise BackupError(f"guest tar failed: {redact_text(completed.stderr)}")

    def extract_archive(
        self,
        sandbox: str,
        workspace: str,
        archive: str | Path,
        guest_archive: str,
    ) -> None:
        """Copy a validated host archive into the guest and extract it."""
        self.run(sandbox, ["mkdir", "-p", workspace])
        copy = self._runner.run(
            ["sbx", "cp", str(archive), f"{sandbox}:{guest_archive}"],
            check=False,
        )
        if copy.returncode != 0:
            raise ConflictError("native archive transfer failed")
        self.run(sandbox, ["tar", "-xzf", guest_archive, "-C", workspace])
        self.run(sandbox, ["rm", "-f", guest_archive])

    def git_state(self, sandbox: str, workspace: str) -> dict[str, Any]:
        """Read guest Git branch, head and dirty state."""
        result: dict[str, Any] = {"branch": None, "head": None, "dirty": None}
        branch = self._runner.run(
            [
                "sbx",
                "exec",
                "--no-progress",
                "-w",
                workspace,
                sandbox,
                "--",
                "git",
                "rev-parse",
                "--abbrev-ref",
                "HEAD",
            ],
            check=False,
        )
        if branch.returncode == 0:
            result["branch"] = branch.stdout.strip()
        head = self._runner.run(
            [
                "sbx",
                "exec",
                "--no-progress",
                "-w",
                workspace,
                sandbox,
                "--",
                "git",
                "rev-parse",
                "HEAD",
            ],
            check=False,
        )
        if head.returncode == 0:
            result["head"] = head.stdout.strip()
        status = self._runner.run(
            [
                "sbx",
                "exec",
                "--no-progress",
                "-w",
                workspace,
                sandbox,
                "--",
                "git",
                "status",
                "--porcelain",
            ],
            check=False,
        )
        if status.returncode == 0:
            result["dirty"] = bool(status.stdout.strip())
        return result

    def configure_opencode_service(self, sandbox: str, port: str) -> GuestCommandResult:
        """Configure and start the guest OpenCode managed service on loopback."""
        self.run(sandbox, ["opencode", "service", "set", "hostname", "127.0.0.1"])
        self.run(sandbox, ["opencode", "service", "set", "port", port])
        self.run(sandbox, ["opencode", "service", "set", "remote", "false"])
        self.run(sandbox, ["opencode", "service", "start"])
        return self.run(sandbox, ["opencode", "service", "status"])
