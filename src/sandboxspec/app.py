"""cwd-oriented command dispatcher for installed and wrapper CLI use."""

from __future__ import annotations

import sys
from collections.abc import Sequence

from sandboxspec import cli

USAGE = """usage: sandboxspec <command> [options]

Project commands (run from a project with .sandbox/sandbox.yaml):
  init       scaffold project-owned sandbox config from the catalog
  plan       review the project provisioning plan
  provision  create and commission the sandbox
  reconcile  apply supported mutable changes
  verify     read-only verification report
  connect    print native OpenCode/VS Code/SSH connection steps
  backup     create a manifest-backed backup
  restore    restore a backup into another declared project
  remove     backup-gated, confirmed sandbox removal

Configuration commands:
  config init|path        seed or locate user host configuration

Host commands:
  host plan|check|apply   review, check or apply the host baseline
  discover                write read-only native capability evidence

Legacy catalog projects remain available with --project NAME. Inside a project,
`plan --host` and `apply --host` target the host.
"""

_COMMANDS = {
    "config": ("sandboxspec.commands.config", "main"),
    "init": ("sandboxspec.commands.init", "main"),
    "plan": ("sandboxspec.commands.plan", "main"),
    "apply": ("sandboxspec.commands.apply", "main"),
    "provision": ("sandboxspec.commands.provision", "main"),
    "reconcile": ("sandboxspec.commands.reconcile", "main"),
    "verify": ("sandboxspec.commands.verify", "main"),
    "connect": ("sandboxspec.commands.connect", "main"),
    "backup": ("sandboxspec.commands.backup", "main"),
    "restore": ("sandboxspec.commands.restore", "main"),
    "remove": ("sandboxspec.commands.remove", "main"),
    "discover": ("sandboxspec.commands.discover", "main"),
    "host": ("sandboxspec.commands.platform", "main"),
}


def _dispatch(argv: Sequence[str] | None = None) -> int:
    if not argv or argv[0] in {"-h", "--help"}:
        print(USAGE.rstrip())
        return 0
    command, rest = argv[0], list(argv[1:])
    target = _COMMANDS.get(command)
    if target is None:
        print(f"error: unknown command: {command}", file=sys.stderr)
        print(USAGE.rstrip(), file=sys.stderr)
        return int(cli.ExitCode.INVALID_CONFIG)
    module_name, function_name = target
    module = __import__(module_name, fromlist=[function_name])
    return int(getattr(module, function_name)(rest))


def main(argv: Sequence[str] | None = None) -> int:
    """Dispatch a sandboxspec command with stable error mapping."""
    arguments = list(sys.argv[1:] if argv is None else argv)
    return cli.run_cli(_dispatch, arguments)


if __name__ == "__main__":
    raise SystemExit(main())
