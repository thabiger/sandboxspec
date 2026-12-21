"""Trusted argv execution, native-command display and secret redaction.

The runner never uses a shell. Every native invocation is an argument vector.
Shell quoting is used only for human-readable display of a redacted command.
"""

from __future__ import annotations

import logging
import os
import re
import shlex
import shutil
import subprocess
import time
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path

from sandboxspec.domain.errors import CapabilityError, RuntimeFailure, SecurityBlock

_SECRET_PATTERNS = (
    re.compile(r"sbx-cs-[A-Za-z0-9_-]{8,}"),
    re.compile(r"oc_sk_[A-Za-z0-9._-]{8,}"),
    re.compile(r"sk-[A-Za-z0-9_-]{16,}"),
    re.compile(r"gh[pousr]_[A-Za-z0-9]{20,}"),
    re.compile(r"(?i)(authorization\s*:\s*bearer\s+)\S+"),
    re.compile(r"(?i)(x-api-key\s*:\s*)\S+"),
    re.compile(r"(?i)(password\s*[=:]\s*)\S+"),
)
_REDACTED = "<redacted>"

logger = logging.getLogger(__name__)


def redact_text(value: str) -> str:
    """Redact common credential shapes from text intended for output."""
    text = value
    for pattern in _SECRET_PATTERNS:
        text = (
            pattern.sub(lambda m: m.group(1) + _REDACTED, text)
            if pattern.groups
            else pattern.sub(_REDACTED, text)
        )
    return text


def display_argv(argv: Sequence[str]) -> str:
    """Return a redacted, shell-quoted rendering for human review only."""
    return redact_text(shlex.join(list(argv)))


@dataclass(frozen=True)
class CommandResult:
    """Captured result of a trusted native command."""

    argv: tuple[str, ...]
    returncode: int
    stdout: str
    stderr: str
    duration_seconds: float

    def check(self) -> CommandResult:
        """Raise RuntimeFailure if the command failed."""
        if self.returncode != 0:
            raise RuntimeFailure(
                f"command failed ({self.returncode}): {display_argv(self.argv)}\n"
                f"{redact_text(self.stderr.strip())}"
            )
        return self

    def redacted_stdout(self) -> str:
        """Return redacted standard output."""
        return redact_text(self.stdout)

    def redacted_stderr(self) -> str:
        """Return redacted standard error."""
        return redact_text(self.stderr)


class Runner:
    """Execute trusted native tools as argv, with cloud, timeout and shell guards."""

    _CLOUD_ENV_NAMES = (
        "SBX_CLOUD",
        "DOCKER_SANDBOXES_CLOUD",
        "DOCKER_CLOUD",
    )

    def __init__(
        self,
        *,
        path_env: str | None = None,
        env: Mapping[str, str] | None = None,
        timeout: float = 120.0,
    ) -> None:
        """Create a runner with an explicit PATH, environment and default timeout.

        Non-interactive native commands use ``timeout`` seconds unless a
        per-command override is supplied. Interactive approval commands
        intentionally have no timeout; see :meth:`run_interactive`.
        """
        self.path_env = path_env if path_env is not None else ""
        self.base_env = dict(env) if env is not None else {}
        self.timeout = timeout
        self._assert_no_cloud_environment(self.base_env)

    @staticmethod
    def _assert_no_cloud_environment(env: Mapping[str, str]) -> None:
        for name in Runner._CLOUD_ENV_NAMES:
            value = env.get(name)
            if value is not None and value.strip().lower() not in {"", "0", "false", "no"}:
                raise SecurityBlock(f"cloud selection is forbidden (environment {name}=...)")

    def resolve(self, executable: str) -> str:
        """Resolve and validate a trusted executable path."""
        if not executable or "\x00" in executable:
            raise CapabilityError("empty or invalid executable")
        if os.sep in executable:
            path = Path(executable)
            if not path.is_absolute():
                raise CapabilityError(
                    f"executable must be absolute when it contains a path: {executable}"
                )
            if not path.is_file() or not os.access(path, os.X_OK):
                raise CapabilityError(f"trusted executable is not runnable: {executable}")
            return str(path)
        found = shutil.which(executable, path=self.path_env)
        if found is None:
            raise CapabilityError(f"required native executable not found: {executable}")
        return found

    def validate_argv(self, argv: Sequence[str]) -> list[str]:
        """Validate an argv vector and reject cloud execution."""
        if not argv:
            raise CapabilityError("empty argument vector")
        if not all(isinstance(item, str) for item in argv):
            raise CapabilityError("argument vector must contain only strings")
        if any("\x00" in item for item in argv):
            raise CapabilityError("argument vector contains a NUL byte")
        if any(item == "--cloud" for item in argv):
            raise SecurityBlock("cloud execution is forbidden (--cloud)")
        if argv[0] == "sbx" and any(item.startswith("--cloud") for item in argv):
            raise SecurityBlock("cloud execution is forbidden")
        return list(argv)

    def run(
        self,
        argv: Sequence[str],
        *,
        timeout: float | None = None,
        check: bool = True,
        cwd: str | Path | None = None,
        env: Mapping[str, str] | None = None,
        input_text: str | None = None,
    ) -> CommandResult:
        """Execute a trusted argv vector and capture its result.

        Resolves the executable from the trusted PATH, rejects cloud execution,
        runs without a shell, and captures text output. Interactive native approval
        is intentionally a separate method.

        Args:
            argv: Command and literal arguments.
            timeout: Optional per-command timeout override.
            check: Raise on non-zero status when true.
            cwd: Optional host working directory.
            env: Optional environment additions.
            input_text: Optional standard input text.

        Returns:
            Captured command result.

        Raises:
            CapabilityError: The executable is missing or not runnable.
            SecurityBlock: Cloud execution was requested.
            RuntimeFailure: The command failed or timed out.
        """
        command = self.validate_argv(argv)
        command[0] = self.resolve(command[0])
        merged_env = dict(self.base_env)
        if env:
            merged_env.update(env)
        self._assert_no_cloud_environment(merged_env)
        effective_timeout = timeout or self.timeout
        started = time.monotonic()
        try:
            completed = subprocess.run(
                command,
                cwd=str(cwd) if cwd is not None else None,
                env=merged_env,
                input=input_text,
                text=True,
                capture_output=True,
                timeout=effective_timeout,
                shell=False,
                check=False,
            )
        except FileNotFoundError as exc:
            raise CapabilityError(f"native executable disappeared: {command[0]}") from exc
        except PermissionError as exc:
            raise CapabilityError(f"native executable is not runnable: {command[0]}") from exc
        except subprocess.TimeoutExpired as exc:
            logger.info(
                "native command timed out: argv=%s timeout=%.1fs",
                display_argv(command),
                effective_timeout,
            )
            raise RuntimeFailure(f"command timed out: {display_argv(command)}") from exc
        result = CommandResult(
            argv=tuple(command),
            returncode=completed.returncode,
            stdout=completed.stdout or "",
            stderr=completed.stderr or "",
            duration_seconds=round(time.monotonic() - started, 3),
        )
        logger.info(
            "native command completed: argv=%s returncode=%d duration=%.3fs",
            display_argv(command),
            result.returncode,
            result.duration_seconds,
        )
        if check and result.returncode != 0:
            raise RuntimeFailure(
                f"command failed ({result.returncode}): {display_argv(command)}\n"
                f"{result.redacted_stderr().strip()}"
            )
        return result

    def run_interactive(
        self,
        argv: Sequence[str],
        *,
        cwd: str | Path | None = None,
        env: Mapping[str, str] | None = None,
    ) -> int:
        """Run a native interactive command, preserving native plan approval.

        This is used only for commands whose approval must remain native, such as
        `sbx env create` and `sbx env rm`. The caller is responsible for the
        automation-level confirmation before invoking this method.

        Interactive native commands intentionally wait for operator approval
        with no timeout, so the non-interactive command timeout policy does not
        apply here.
        """
        command = self.validate_argv(argv)
        command[0] = self.resolve(command[0])
        merged_env = dict(self.base_env)
        if env:
            merged_env.update(env)
        self._assert_no_cloud_environment(merged_env)
        completed = subprocess.run(
            command,
            cwd=str(cwd) if cwd is not None else None,
            env=merged_env,
            shell=False,
            check=False,
        )
        logger.info(
            "interactive native command completed: argv=%s returncode=%d",
            display_argv(command),
            completed.returncode,
        )
        return completed.returncode
