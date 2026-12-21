"""Plan/apply/check the generic host baseline."""

from __future__ import annotations

import argparse
import logging
from collections.abc import Sequence

from sandboxspec import cli, config, policy, security, settings
from sandboxspec.adapters.native_runner import Runner
from sandboxspec.adapters.sbx_settings import SbxSettingsGateway
from sandboxspec.adapters.state_store import StateStore
from sandboxspec.domain import plan as plan_model
from sandboxspec.domain import settings as settings_domain
from sandboxspec.domain.catalog import PlatformSpec
from sandboxspec.domain.errors import AppError

logger = logging.getLogger(__name__)


def _host_policy_issues(runner: Runner) -> list[security.SecurityIssue]:
    try:
        rules = policy.load_native_rules(runner)
    except AppError as exc:
        logger.warning(
            "could not inspect native policy for host baseline: error=%s",
            cli.redact_text(str(exc)),
        )
        return [security.SecurityIssue("S04", f"could not inspect native policy: {exc}")]
    for rule in rules:
        if (
            rule.decision == "deny"
            and rule.scope == "global"
            and rule.applies_to in {"all", "global"}
            and rule.resource_type == "network"
        ):
            return []
    return [
        security.SecurityIssue(
            "S04",
            "no active global network deny fallback was observed; inspect `sbx policy ls --wide`",
        )
    ]


def _collect() -> tuple[PlatformSpec, StateStore, Runner, dict[str, settings_domain.SettingMeta]]:
    platform = cli.load_platform()
    state = cli.build_state()
    runner = cli.build_runner()
    metadata = SbxSettingsGateway(runner).load_metadata(settings_domain.platform_keys(platform))
    return platform, state, runner, metadata


def _plan_text(
    changes: Sequence[settings_domain.SettingChange],
    issues: Sequence[security.SecurityIssue],
) -> plan_model.Plan:
    platform_path = config.platform_config_path(cli.catalog_root())
    lines = [
        f"Configuration: {platform_path} sha256={config.file_sha256(platform_path)}",
        "Scope: host-global Docker Sandboxes settings",
        "",
        settings.format_setting_plan(changes),
        "",
        "Independent security assertions:",
        *(f"  ! [{issue.code}] {issue.message}" for issue in issues),
        *([] if issues else ["  = mandatory baseline currently satisfied"]),
        "",
        "Daemon restarts are never performed automatically. Any setting marked",
        "`requires daemon restart` needs a separate operator decision.",
    ]
    return plan_model.Plan.build(
        "Host baseline plan",
        lines,
        config.file_sha256(platform_path),
        settings.format_setting_plan(changes),
        "\n".join(f"{issue.code}:{issue.message}" for issue in issues),
    )


@cli.settings_bound
def main_plan(argv: Sequence[str] | None = None) -> int:
    """Print the reviewed host baseline plan."""
    parser = argparse.ArgumentParser(prog="platform.py plan")
    parser.parse_args(argv)
    platform, _state, runner, metadata = _collect()
    changes = settings_domain.plan_settings(
        metadata, platform.sbx.settings.set, platform.sbx.settings.unset
    )
    issues = security.check_platform_assertions(platform, metadata) + _host_policy_issues(runner)
    reviewed = _plan_text(changes, issues)
    cli.print_plan(reviewed.title, reviewed.body, digest=reviewed.digest)
    logger.info(
        "presented host baseline plan: changes=%d issues=%d",
        len(changes),
        len(issues),
    )
    return 0


@cli.settings_bound
def main_check(argv: Sequence[str] | None = None) -> int:
    """Check the host baseline without mutation."""
    parser = argparse.ArgumentParser(prog="platform.py check")
    parser.parse_args(argv)
    platform, _state, runner, metadata = _collect()
    issues = security.check_platform_assertions(platform, metadata) + _host_policy_issues(runner)
    logger.info("checked host baseline: issues=%d", len(issues))
    if issues:
        for issue in issues:
            print(f"[{issue.code}] {issue.message}")
        return int(cli.ExitCode.SECURITY_BLOCK)
    print("Host baseline checks passed.")
    return 0


@cli.settings_bound
def main_apply(argv: Sequence[str] | None = None) -> int:
    """Apply the reviewed host baseline after confirmation."""
    parser = argparse.ArgumentParser(prog="platform.py apply")
    parser.add_argument("--confirm-hash")
    args = parser.parse_args(argv)
    platform, state, runner, metadata = _collect()
    changes = settings_domain.plan_settings(
        metadata, platform.sbx.settings.set, platform.sbx.settings.unset
    )
    issues = security.check_platform_assertions(platform, metadata) + _host_policy_issues(runner)
    reviewed = _plan_text(changes, issues)
    cli.print_plan(reviewed.title, reviewed.body, digest=reviewed.digest)
    cli.require_confirmation(
        digest=reviewed.digest,
        provided_hash=args.confirm_hash,
        prompt="Apply these host-global Docker Sandboxes setting changes?",
        typed_value="apply-host-baseline",
    )
    with state.lock("host-settings"):
        result = settings.apply_settings(
            runner,
            changes,
            confirmed=True,
            extra_keys=settings_domain.platform_keys(platform),
        )
    post_issues = security.check_platform_assertions(
        platform, result.post_metadata
    ) + _host_policy_issues(runner)
    timestamp = state.now()
    evidence = {
        "schema_version": 1,
        "at": timestamp,
        "platform_file_sha256": config.file_sha256(config.platform_config_path(cli.catalog_root())),
        "plan_digest": reviewed.digest,
        "applied": [
            {
                "key": change.key,
                "action": change.action,
                "native_argv": list(change.argv),
                "requires_restart": change.requires_restart,
            }
            for change in result.applied
        ],
        "skipped": [change.key for change in result.skipped],
        "restart_required": result.restart_required,
        "post_assertions": [
            {"code": issue.code, "message": issue.message} for issue in post_issues
        ],
    }
    path = state.write_evidence(f"platform-apply-{timestamp.replace(':', '')}.json", evidence)
    state.journal("platform.apply", {"evidence": str(path), "applied": len(result.applied)})
    logger.info(
        "applied host baseline: applied=%d skipped=%d",
        len(result.applied),
        len(result.skipped),
    )
    print(f"\nApplied {len(result.applied)} setting change(s); skipped {len(result.skipped)}.")
    print(f"Evidence: {path}")
    if result.restart_required:
        print(
            "A daemon restart is required: review the affected projects, then run "
            "`sbx daemon restart`."
        )
    if post_issues:
        for issue in post_issues:
            print(f"[{issue.code}] {issue.message}")
        return int(cli.ExitCode.SECURITY_BLOCK)
    print("Host baseline assertions passed.")
    return 0


@cli.settings_bound
def main(argv: Sequence[str] | None = None) -> int:
    """Dispatch host platform plan, check or apply."""
    parser = argparse.ArgumentParser(prog="platform.py")
    parser.add_argument("command", choices=["plan", "apply", "check"])
    parser.add_argument("--confirm-hash")
    args = parser.parse_args(argv)
    if args.command == "plan":
        return main_plan([])
    if args.command == "check":
        return main_check([])
    return main_apply(["--confirm-hash", args.confirm_hash] if args.confirm_hash else [])


if __name__ == "__main__":
    raise SystemExit(cli.run_cli(main))
