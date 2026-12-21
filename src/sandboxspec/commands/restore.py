"""Restore a backup into a new, already-declared project environment."""

from __future__ import annotations

import argparse
import logging
from collections.abc import Sequence
from pathlib import Path

from sandboxspec import cli, guest, recovery
from sandboxspec import project as project_model
from sandboxspec.adapters.sbx_environment import SbxEnvironmentGateway
from sandboxspec.adapters.sbx_policy import SbxPolicyGateway
from sandboxspec.adapters.state_store import BackupIndex, StateStore
from sandboxspec.domain import plan as plan_model
from sandboxspec.domain.environment import assert_project_identity
from sandboxspec.domain.errors import AppError, Cancelled, ConflictError, SecurityBlock
from sandboxspec.domain.project import BackupIndexEntry, Receipt
from sandboxspec.services.policy_reconciliation import PolicyReconciliationService

logger = logging.getLogger(__name__)


def _backup_entry(state: StateStore, backup_id: str) -> BackupIndexEntry:
    entry = BackupIndex(state).find(backup_id)
    if entry is not None:
        return entry
    raise ConflictError(f"backup is not in the local index: {backup_id}")


def _extract_restore(
    context: project_model.ProjectContext,
    archive: Path,
    session_dir: Path | None,
) -> None:
    runner = context.runner
    project_name = context.project.name
    workspace = context.project.workspace.directory
    guest.run_guest(runner, project_name, ["mkdir", "-p", workspace])
    guest_archive = f"/tmp/sandboxspec-restore-{context.state.now().replace(':', '')}.tar.gz"
    copy = runner.run(["sbx", "cp", str(archive), f"{project_name}:{guest_archive}"], check=False)
    if copy.returncode != 0:
        raise ConflictError("native archive transfer failed")
    guest.run_guest(runner, project_name, ["tar", "-xzf", guest_archive, "-C", workspace])
    guest.run_guest(runner, project_name, ["rm", "-f", guest_archive])
    if session_dir and session_dir.is_dir():
        for session_file in sorted(session_dir.glob("session-*.json")):
            remote = f"/tmp/{session_file.name}"
            copy = runner.run(
                ["sbx", "cp", str(session_file), f"{project_name}:{remote}"], check=False
            )
            if copy.returncode != 0:
                raise ConflictError(f"native session transfer failed: {session_file.name}")
            guest.run_guest(
                runner,
                project_name,
                ["opencode", "session", "import", remote],
            )
            guest.run_guest(runner, project_name, ["rm", "-f", remote])


@cli.settings_bound
def main(argv: Sequence[str] | None = None) -> int:
    """Confirm and restore a backup into a new project."""
    parser = argparse.ArgumentParser(prog="restore.py")
    parser.add_argument("--project", default=cli.project_from_environment())
    parser.add_argument("--backup", default=cli.backup_from_environment())
    parser.add_argument("--confirm-hash")
    args = parser.parse_args(argv)
    if not args.backup:
        raise Cancelled("BACKUP is required")
    platform = cli.load_platform()
    state = cli.build_state()
    entry = _backup_entry(state, args.backup)
    manifest = recovery.validate_backup(
        entry.path, max_uncompressed_gib=int(platform.backup.max_archive_gib)
    )
    if manifest.get("workspace_backup") == "host-skipped":
        raise SecurityBlock(
            "restore is not available for host-skipped backups: no source archive exists; "
            "restore source from the host repository or VCS and restore only mountless backups"
        )
    target = cli.resolve_project_target(args.project)
    target_project_name = target.name
    if target_project_name == manifest.get("project"):
        raise SecurityBlock("restore must target a different project name in v1")
    logger.info(
        "restore requested: backup=%s source_project=%s target_project=%s",
        args.backup,
        manifest.get("project"),
        target_project_name,
    )
    try:
        target_context = project_model.load_context(
            target.name,
            root=target.catalog_root,
            state=state,
            runner=cli.build_runner(),
            project_root=target.project_root,
        )
    except AppError as exc:
        logger.info(
            "restore target context unavailable: project=%s error=%s",
            target_project_name,
            cli.redact_text(str(exc)),
        )
        raise ConflictError(
            f"target project composition does not exist or is invalid: {target_project_name}; "
            "create projects/<name>.yaml or .sandbox/sandbox.yaml explicitly first"
        ) from exc
    if target_context.project.workspace.mount == "host":
        raise SecurityBlock(
            "restore target has a host-mounted workspace; restore only writes into a "
            "mountless guest workspace"
        )
    environment_gateway = SbxEnvironmentGateway(target_context.runner)
    if environment_gateway.find_sandbox(target_project_name) is not None:
        raise ConflictError(f"target sandbox already exists: {target_project_name}")
    _native_argv, native_output = project_model.native_plan(target_context)
    body = [
        f"Restore backup {args.backup}",
        f"Source project: {manifest.get('project')}",
        f"Target project: {target_project_name}",
        f"Target workspace: {target_context.project.workspace.directory}",
        f"Archive: {entry.path}/backup.tar.gz",
        "Native target environment plan:",
        native_output or "(no output)",
        "",
        "Restore re-applies current trusted policy and configuration, not old policy.",
        "Archived files are validated on the host and extracted only inside the guest workspace.",
    ]
    reviewed = plan_model.Plan.build(
        "Restore plan",
        body,
        args.backup,
        target_project_name,
        native_output,
        manifest.get("archive", {}).get("sha256", ""),
    )
    cli.print_plan(reviewed.title, reviewed.body, digest=reviewed.digest)
    cli.require_confirmation(
        digest=reviewed.digest,
        provided_hash=args.confirm_hash,
        prompt="Create the target sandbox and restore this backup?",
        typed_value=target_project_name,
    )
    project_model.preflight(target_context)
    with target_context.state.lock(f"project-{target_project_name}"):
        creation_warnings = environment_gateway.create_environment(
            target_context.files,
            target_project_name,
            confirmed=True,
            mode=target_context.mode,
            workspace=target_context.project.workspace,
        )
        info = environment_gateway.inspect_sandbox(target_project_name)
        inspection_warnings = assert_project_identity(
            info,
            target_context.project,
            mode=target_context.mode,
        )
        native = project_model.native_rules(target_context)
        planned_policy = project_model.policy_plan(target_context, native)
        if planned_policy.conflicts:
            raise ConflictError("; ".join(planned_policy.conflicts))
        PolicyReconciliationService(SbxPolicyGateway(target_context.runner)).apply_policy(
            planned_policy
        )
        guest.bootstrap_guest(
            target_context.runner, target_project_name, target_context.template, confirmed=True
        )
        project_model.deploy_config(target_context)
        _extract_restore(
            target_context,
            Path(entry.path) / "backup.tar.gz",
            Path(entry.path) / "sessions" if manifest.get("sessions", {}).get("count") else None,
        )
        warnings = [*target_context.warnings, *creation_warnings, *inspection_warnings]
        receipt = Receipt(
            schema_version=1,
            project=target_project_name,
            status="restored-unverified",
            updated_at=target_context.state.now(),
            security_mode=target_context.mode,
            workspace=project_model._workspace_contract(target_context),
            source=project_model.project_source(target_context),
            config_hashes=project_model.config_hashes(target_context),
            kits=tuple(project_model._receipt_kits(target_context)),
            accepted_warnings=tuple(project_model._receipt_warnings(warnings)),
            sandbox={"name": target_project_name, "id": info.id},
            restore={
                "backup_id": args.backup,
                "source_project": manifest.get("project"),
                "archive_sha256": manifest.get("archive", {}).get("sha256"),
                "session_count": manifest.get("sessions", {}).get("count"),
            },
            notes=(
                "Application tests and GUI checks remain required before declaring "
                "recovery verified.",
            ),
        )
        target_context.state.write_receipt(target_project_name, receipt)
        target_context.state.journal(
            "restore.complete",
            {"project": target_project_name, "backup_id": args.backup, "sandbox_id": info.id},
        )
    logger.info(
        "restored backup: backup_id=%s project=%s sandbox_id=%s",
        args.backup,
        target_project_name,
        info.id,
    )
    print(f"\nRestored {args.backup} into {target_project_name} ({info.id}).")
    print("Restore is not verified until tests, hashes and application checks pass.")
    return 0


if __name__ == "__main__":
    raise SystemExit(cli.run_cli(main))
