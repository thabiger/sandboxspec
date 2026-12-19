"""Print or prepare the selected OpenCode Desktop connection strategy."""

from __future__ import annotations

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import argparse
from collections.abc import Sequence

from lib import cli, environment, guest, security, settings
from lib import project as project_model
from lib.errors import Cancelled, ConflictError


def _check_ssh(name: str, runner) -> list[str]:
    result = runner.run(["ssh", "-G", f"{name}.sbx"], check=False)
    if result.returncode != 0:
        return ["`ssh -G` failed; run `sbx setup ssh` and retry"]
    values = {}
    for line in result.stdout.splitlines():
        if " " in line:
            key, value = line.split(None, 1)
            values.setdefault(key.lower(), value)
    issues: list[str] = []
    if "proxycommand" not in values:
        issues.append("no Docker sandbox ProxyCommand was found in the resolved SSH config")
    if values.get("stricthostkeychecking", "").lower() == "no":
        issues.append("StrictHostKeyChecking is disabled; restore strict host-key verification")
    return issues


def main(argv: Sequence[str] | None = None) -> int:
    """Print or prepare the selected OpenCode connection strategy."""
    parser = argparse.ArgumentParser(prog="connect.py")
    parser.add_argument("--project", default=cli.project_from_environment())
    parser.add_argument("--managed-service", action="store_true")
    parser.add_argument("--apply", action="store_true")
    args = parser.parse_args(argv)
    if not args.project:
        raise Cancelled("PROJECT is required")
    context = project_model.load_context(
        args.project,
        root=cli.repo_root(),
        state=cli.build_state(),
        runner=cli.build_runner(),
    )
    if environment.find_sandbox(context.runner, args.project) is None:
        raise ConflictError(f"sandbox {args.project!r} does not exist; provision it first")
    info = environment.inspect_sandbox(context.runner, args.project)
    findings = environment.assert_project_identity(info, context.project, mode=context.mode)
    for finding in findings:
        print(f"WARNING: {finding.display()}")
    metadata = settings.load_metadata(context.runner, settings.platform_keys(context.platform))
    security.raise_for_issues(security.check_platform_assertions(context.platform, metadata))
    print(f"Sandbox {info.name} ({info.id}) is {info.state}.")
    print(f"Canonical workspace: {context.project['workspace']['directory']}")
    if args.managed_service or context.project["opencode"]["connection"] == "managed-server":
        if not args.apply:
            print("Managed service plan (no changes made):")
            print(f"  sbx exec --no-progress {args.project} -- opencode service set hostname 127.0.0.1")
            print(
                "  sbx exec --no-progress {} -- opencode service set port {}".format(
                    args.project, context.platform["connection"]["guest_port"]
                )
            )
            print(f"  sbx exec --no-progress {args.project} -- opencode service set remote false")
            print(f"  sbx exec --no-progress {args.project} -- opencode service start")
            print(f"  sbx exec --no-progress {args.project} -- opencode service status")
            print("  # then forward from the Mac:")
            host_port = (
                context.project["opencode"].get("host_port") or context.platform["connection"]["host_port_range"][0]
            )
            print(
                "  ssh -N -o ForwardAgent=no -o ExitOnForwardFailure=yes "
                f"-L 127.0.0.1:{host_port}:127.0.0.1:"
                f"{context.platform['connection']['guest_port']} {args.project}.sbx"
            )
            return 0
        cli.require_confirmation(
            digest=cli.plan_hash(args.project, "managed-service"),
            provided_hash=None,
            prompt="Configure and start the guest OpenCode background service?",
            typed_value=args.project,
        )
        service_port = str(context.platform["connection"]["guest_port"])
        guest.run_guest(context.runner, args.project, ["opencode", "service", "set", "hostname", "127.0.0.1"])
        guest.run_guest(context.runner, args.project, ["opencode", "service", "set", "port", service_port])
        guest.run_guest(context.runner, args.project, ["opencode", "service", "set", "remote", "false"])
        guest.run_guest(context.runner, args.project, ["opencode", "service", "start"])
        status = guest.run_guest(context.runner, args.project, ["opencode", "service", "status"])
        print(status.stdout.strip() or status.stderr.strip())
        print("Do not use `opencode pair --remote`; pair locally only if Desktop SSH is not selected.")
        return 0
    print("Native desktop SSH strategy selected. No tunnel or service was started.")
    issues = _check_ssh(args.project, context.runner)
    for issue in issues:
        print(f"  WARNING: {issue}")
    print("OpenCode Desktop: add/select the remote SSH host and open the canonical workspace above.")
    print("VS Code:")
    print("  code --remote ssh-remote+{}.sbx {}".format(args.project, context.project["workspace"]["directory"]))
    print("Terminal:")
    print(f"  ssh -o ForwardAgent=no {args.project}.sbx")
    return 0


if __name__ == "__main__":
    raise SystemExit(cli.run_cli(main))
