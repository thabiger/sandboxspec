"""cwd-oriented command dispatcher for installed and wrapper CLI use."""

from __future__ import annotations

import sys
from collections.abc import Sequence

from lib import cli

USAGE = """usage: ai-workspace <command> [options]

Project commands (run from a project with .sandbox/workspace.yaml):
  init       scaffold project-owned sandbox config from the catalog
  plan       review the project provisioning plan
  provision  create and commission the sandbox
  reconcile  apply supported mutable changes
  verify     read-only verification report
  connect    print native OpenCode/VS Code/SSH connection steps
  backup     create a manifest-backed backup
  restore    restore a backup into another declared project
  remove     backup-gated, confirmed sandbox removal

Host commands:
  host plan|check|apply   review, check or apply the host baseline
  discover                write read-only native capability evidence

Legacy catalog projects remain available with --project NAME from the tool
repository. Inside a project, `plan --host` and `apply --host` target the host.
"""

_COMMANDS = {
    "init": ("scripts.init", "main"),
    "plan": ("scripts.plan", "main"),
    "apply": ("scripts.apply", "main"),
    "provision": ("scripts.provision", "main"),
    "reconcile": ("scripts.reconcile", "main"),
    "verify": ("scripts.verify", "main"),
    "connect": ("scripts.connect", "main"),
    "backup": ("scripts.backup", "main"),
    "restore": ("scripts.restore", "main"),
    "remove": ("scripts.remove", "main"),
    "discover": ("scripts.discover", "main"),
    "host": ("scripts.platform", "main"),
}


def _dispatch(argv: Sequence[str]) -> int:
    if not argv or argv[0] in {"-h", "--help"}:
        print(USAGE.rstrip())
        return 0
    command, rest = argv[0], list(argv[1:])
    target = _COMMANDS.get(command)
    if target is None:
        print(f"error: unknown command: {command}", file=sys.stderr)
        print(USAGE.rstrip(), file=sys.stderr)
        return 2
    module_name, function_name = target
    module = __import__(module_name, fromlist=[function_name])
    return int(getattr(module, function_name)(rest))


def main(argv: Sequence[str] | None = None) -> int:
    """Dispatch an ai-workspace command with stable error mapping."""
    arguments = list(sys.argv[1:] if argv is None else argv)
    return cli.run_cli(_dispatch, arguments)


if __name__ == "__main__":
    raise SystemExit(main())
