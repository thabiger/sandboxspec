"""Print or prepare the selected OpenCode Desktop connection strategy."""

from __future__ import annotations

import argparse
import logging
from collections.abc import Sequence

from sandboxspec import cli, guest
from sandboxspec.adapters.sbx_environment import SbxEnvironmentGateway
from sandboxspec.adapters.sbx_settings import SbxSettingsGateway
from sandboxspec.domain import settings as settings_domain
from sandboxspec.domain.environment import assert_project_identity
from sandboxspec.domain.errors import ConflictError
from sandboxspec.domain.security import check_platform_assertions, raise_for_issues

logger = logging.getLogger(__name__)


def _check_ssh(name: str, runner: cli.Runner) -> list[str]:
    result = runner.run(["ssh", "-G", f"{name}.sbx"], check=False)
    if result.returncode != 0:
        return ["`ssh -G` failed; run `sbx setup ssh` and retry"]
    values: dict[str, str] = {}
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


@cli.settings_bound
def main(argv: Sequence[str] | None = None) -> int:
    """Print or prepare the selected OpenCode connection strategy."""
    parser = argparse.ArgumentParser(prog="connect.py")
    parser.add_argument("--project", default=cli.project_from_environment())
    parser.add_argument("--managed-service", action="store_true")
    parser.add_argument("--apply", action="store_true")
    args = parser.parse_args(argv)
    context = cli.project_context(args.project)
    name = context.project.name
    logger.info(
        "connect requested: sandbox=%s managed_service=%s apply=%s",
        name,
        args.managed_service,
        args.apply,
    )
    environment_gateway = SbxEnvironmentGateway(context.runner)
    if environment_gateway.find_sandbox(name) is None:
        raise ConflictError(f"sandbox {name!r} does not exist; provision it first")
    info = environment_gateway.inspect_sandbox(name)
    findings = assert_project_identity(info, context.project, mode=context.mode)
    for finding in findings:
        print(f"WARNING: {finding.display()}")
    metadata = SbxSettingsGateway(context.runner).load_metadata(
        settings_domain.platform_keys(context.platform)
    )
    raise_for_issues(check_platform_assertions(context.platform, metadata))
    print(f"Sandbox {info.name} ({info.id}) is {info.state}.")
    print(f"Canonical workspace: {context.project.workspace.directory}")
    if context.project.workspace.mount == "host":
        print("Workspace mount: host (guest edits affect the host project directory).")
    if args.managed_service or context.project.opencode.connection == "managed-server":
        if not args.apply:
            print("Managed service plan (no changes made):")
            print(f"  sbx exec --no-progress {name} -- opencode service set hostname 127.0.0.1")
            print(
                f"  sbx exec --no-progress {name} -- opencode service set port "
                f"{context.platform.connection.guest_port}"
            )
            print(f"  sbx exec --no-progress {name} -- opencode service set remote false")
            print(f"  sbx exec --no-progress {name} -- opencode service start")
            print(f"  sbx exec --no-progress {name} -- opencode service status")
            print("  # then forward from the Mac:")
            host_port = (
                context.project.opencode.host_port or context.platform.connection.host_port_range[0]
            )
            print(
                "  ssh -N -o ForwardAgent=no -o ExitOnForwardFailure=yes "
                f"-L 127.0.0.1:{host_port}:127.0.0.1:"
                f"{context.platform.connection.guest_port} {name}.sbx"
            )
            return 0
        cli.require_confirmation(
            digest=cli.plan_hash(name, "managed-service"),
            provided_hash=None,
            prompt="Configure and start the guest OpenCode background service?",
            typed_value=name,
        )
        service_port = str(context.platform.connection.guest_port)
        guest.run_guest(
            context.runner, name, ["opencode", "service", "set", "hostname", "127.0.0.1"]
        )
        guest.run_guest(context.runner, name, ["opencode", "service", "set", "port", service_port])
        guest.run_guest(context.runner, name, ["opencode", "service", "set", "remote", "false"])
        guest.run_guest(context.runner, name, ["opencode", "service", "start"])
        status = guest.run_guest(context.runner, name, ["opencode", "service", "status"])
        logger.info("configured managed OpenCode service: sandbox=%s", name)
        print(status.stdout.strip() or status.stderr.strip())
        print(
            "Do not use `opencode pair --remote`; pair locally only if Desktop SSH is not selected."
        )
        return 0
    print("Native desktop SSH strategy selected. No tunnel or service was started.")
    issues = _check_ssh(name, context.runner)
    for issue in issues:
        print(f"  WARNING: {issue}")
    print(
        "OpenCode Desktop: add/select the remote SSH host and open the canonical workspace above."
    )
    print("VS Code:")
    print(f"  code --remote ssh-remote+{name}.sbx {context.project.workspace.directory}")
    print("Terminal:")
    print(f"  ssh -o ForwardAgent=no {name}.sbx")
    return 0


if __name__ == "__main__":
    raise SystemExit(cli.run_cli(main))
