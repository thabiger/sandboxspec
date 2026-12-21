"""Backup manifests, safe archive validation and restore helpers."""

from __future__ import annotations

import hashlib
import json
import logging
import shutil
import tarfile
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from sandboxspec import config, opencode
from sandboxspec.domain.catalog import PlatformSpec
from sandboxspec.domain.errors import AppError, BackupError, ConflictError, SecurityBlock
from sandboxspec.domain.secrets import redact_text
from sandboxspec.environment import (
    NativeEnvFile,
    SandboxInfo,
    assert_workspace_contract,
    inspect_sandbox,
)
from sandboxspec.guest import run_guest
from sandboxspec.runner import Runner
from sandboxspec.state import (
    BackupIndex,
    StateStore,
    atomic_write_json,
    validate_backup_id,
)

BACKUP_SCHEMA = 1
MIN_STAGING_FREE_GIB = 2
logger = logging.getLogger(__name__)
EXCLUDES = (
    ".env",
    ".env.*",
    ".venv",
    "venv",
    "__pycache__",
    "node_modules",
    ".pytest_cache",
    ".ruff_cache",
    ".mypy_cache",
    ".git/hooks",
    "*.pem",
    "*.key",
    ".ssh",
    ".aws",
    ".config/gh",
    ".npmrc",
    ".pypirc",
)


@dataclass
class BackupPlan:
    """Reviewed information for one project backup."""

    backup_id: str
    project: str
    sandbox: SandboxInfo
    workspace: str
    categories: list[str]
    session_count: int
    archive_estimate: str
    warnings: list[str] = field(default_factory=list)
    workspace_mount: str = "none"


@dataclass
class BackupResult:
    """Completed backup directory and manifest metadata."""

    backup_id: str
    directory: Path
    manifest: dict[str, Any]
    archive_sha256: str | None
    session_ids: list[str]


def new_backup_id(project: str, *, clock: config.Clock | None = None) -> str:
    """Generate a lowercase timestamped backup ID from an injected UTC clock."""
    resolved = clock if clock is not None else config.current_settings().clock
    stamp = config.format_backup_timestamp(resolved())
    value = f"{project}-{stamp}"
    validate_backup_id(value)
    return value


def _disk_free_gib(path: Path) -> float:
    usage = shutil.disk_usage(path)
    return usage.free / (1024**3)


def plan_backup(
    runner: Runner,
    *,
    state: StateStore,
    project: Mapping[str, Any],
    backup_id: str | None = None,
) -> BackupPlan:
    """Inspect a project and build a read-only backup plan."""
    info = inspect_sandbox(runner, project["name"])
    raw_security = project.get("security")
    security: Mapping[str, Any] = raw_security if isinstance(raw_security, dict) else {}
    mode = security.get("mode", "enforced")
    findings = assert_workspace_contract(info, project["workspace"], mode=mode)
    host_mounted = project["workspace"].get("mount") == "host"
    sessions = 0
    warnings: list[str] = [finding.display() for finding in findings]
    if project["backup"]["sessions"]:
        try:
            sessions = len(
                opencode.list_sessions(runner, project["name"], project["workspace"]["directory"])
            )
        except AppError as exc:
            logger.warning(
                "session listing failed: project=%s error=%s",
                project["name"],
                redact_text(str(exc)),
            )
            warnings.append(f"session listing failed: {exc}")
    free = _disk_free_gib(state.root)
    if free < MIN_STAGING_FREE_GIB:
        raise BackupError(f"insufficient free space for staging: {free:.1f} GiB")
    return BackupPlan(
        backup_id=backup_id or new_backup_id(project["name"], clock=state.clock),
        project=project["name"],
        sandbox=info,
        workspace=project["workspace"]["directory"],
        categories=["sessions", "configuration"]
        if host_mounted
        else ["source", "git", "sessions", "configuration"],
        session_count=sessions,
        archive_estimate=(
            "source not archived (host-owned workspace; host backup is authoritative)"
            if host_mounted
            else "bounded by workspace size and backup.max_archive_gib"
        ),
        warnings=warnings,
        workspace_mount="host" if host_mounted else "none",
    )


def format_backup_plan(plan: BackupPlan) -> str:
    """Render a human-readable backup plan without the volatile ID."""
    lines = [
        "Backup plan (backup ID is generated at apply time)",
        f"  Project: {plan.project}",
        f"  Sandbox: {plan.sandbox.name} ({plan.sandbox.id}), state {plan.sandbox.state}",
        f"  Workspace: {plan.workspace}",
        (
            "  Workspace mount: host (source not archived; host owns source)"
            if plan.workspace_mount == "host"
            else "  Workspace mount: mountless"
        ),
        f"  Categories: {', '.join(plan.categories)}",
        f"  Sessions: {plan.session_count}",
    ]
    lines.extend(f"  WARNING: {redact_text(warning)}" for warning in plan.warnings)
    return "\n".join(lines)


def _sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _validate_tar_member_name(name: str) -> None:
    if name in {".", "./"}:
        return
    path = Path(name)
    if name.startswith(("/", "..")) or "/../" in name or name == "..":
        raise BackupError(f"archive entry escapes the workspace: {name!r}")
    if any(part == ".." for part in path.parts):
        raise BackupError(f"archive entry contains ..: {name!r}")
    if any(part == "" for part in path.parts):
        raise BackupError(f"archive entry has an empty component: {name!r}")


def validate_archive(path: str | Path, *, max_uncompressed_gib: int) -> list[tarfile.TarInfo]:
    """Validate a tar archive for traversal, links, special files and size.

    The host-side check is independent of guest claims. It rejects absolute
    paths, ``..`` components, escaping symlink/hardlink targets, special files,
    duplicate paths and archives above the uncompressed size limit.

    Args:
        path: Archive to inspect.
        max_uncompressed_gib: Maximum allowed uncompressed size in GiB.

    Returns:
        Validated tar members.

    Raises:
        BackupError: The archive is missing, malformed or unsafe.
    """
    archive = Path(path)
    if not archive.is_file():
        raise BackupError(f"backup archive is missing: {archive}")
    max_bytes = max_uncompressed_gib * 1024**3
    total = 0
    seen: set[str] = set()
    members: list[tarfile.TarInfo] = []
    try:
        with tarfile.open(archive, "r:gz") as handle:
            for member in handle:
                _validate_tar_member_name(member.name)
                normalized = str(Path(member.name))
                if normalized in seen:
                    raise BackupError(f"archive contains a duplicate path: {member.name!r}")
                seen.add(normalized)
                if member.isdev() or member.isfifo():
                    raise BackupError(f"archive contains a special file: {member.name!r}")
                if member.issym() or member.islnk():
                    target = member.linkname
                    if target.startswith("/") or ".." in Path(target).parts:
                        raise BackupError(
                            f"archive link escapes the workspace: {member.name!r} -> {target!r}"
                        )
                total += max(0, member.size)
                if total > max_bytes:
                    raise BackupError("archive exceeds the uncompressed size limit")
                members.append(member)
    except tarfile.TarError as exc:
        raise BackupError(f"invalid tar archive: {exc}") from exc
    return members


def _guest_tar(runner: Runner, sandbox: str, workspace: str, archive_path: str) -> None:
    argv = ["tar", "-czf", archive_path, "-C", workspace]
    argv.extend(f"--exclude={exclude}" for exclude in EXCLUDES)
    argv.append(".")
    completed = runner.run(
        ["sbx", "exec", "--no-progress", sandbox, "--", *argv],
        check=False,
    )
    if completed.returncode != 0:
        raise BackupError(f"guest tar failed: {redact_text(completed.stderr)}")


def _git_state(runner: Runner, sandbox: str, workspace: str) -> dict[str, Any]:
    result: dict[str, Any] = {"branch": None, "head": None, "dirty": None}
    branch = runner.run(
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
    head = runner.run(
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
    status = runner.run(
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


def create_backup(
    runner: Runner,
    *,
    state: StateStore,
    project: Mapping[str, Any],
    files: Sequence[NativeEnvFile],
    platform: PlatformSpec,
    repo_root: str | Path,
    confirmed: bool,
    project_root: str | Path | None = None,
) -> BackupResult:
    """Create a manifest-backed backup of source, Git state and sessions.

    For mountless projects the workspace is archived inside the guest with
    reviewed exclusions, copied to private host staging, and validated for
    traversal, special files, link escapes, duplicates and size before the
    manifest is finalized. For host-mounted projects the source is host-owned:
    no source archive is created, Git/source categories are skipped, and the
    manifest records ``workspace_backup: host-skipped`` with a null archive.
    Session export failures are reported; a backup is not marked complete by
    assumption.

    Args:
        runner: Trusted native command runner.
        state: Private runtime state store.
        project: Validated project composition.
        files: Loaded native environment layers.
        platform: Platform backup limits.
        repo_root: Catalog root for configuration hashing.
        confirmed: Caller approved the backup plan.
        project_root: Project root when configuration is project-owned.

    Returns:
        Completed backup ID, directory, manifest and archive hash (``None``
        when source archiving is skipped for a host-mounted workspace).

    Raises:
        BackupError: Archive, copy or manifest validation failed.
        SecurityBlock: Confirmation is missing.
    """
    if not confirmed:
        raise SecurityBlock("explicit confirmation is required before creating a backup")
    plan = plan_backup(runner, state=state, project=project)
    host_mounted = project["workspace"].get("mount") == "host"
    backup_id = plan.backup_id
    logger.info(
        "creating backup: backup_id=%s project=%s",
        backup_id,
        project["name"],
    )
    final_dir = state.path("backups", backup_id)
    staging = state.path("backups", f".{backup_id}.tmp")
    if final_dir.exists() or staging.exists():
        raise ConflictError(f"backup staging/final directory already exists: {backup_id}")
    staging.mkdir(parents=True, mode=0o700)
    try:
        archive_sha256: str | None = None
        archive_bytes: int | None = None
        archive_members: int | None = None
        if not host_mounted:
            guest_archive = f"/tmp/sandboxspec-{backup_id}.tar.gz"
            _guest_tar(runner, project["name"], project["workspace"]["directory"], guest_archive)
            archive = staging / "backup.tar.gz"
            copy = runner.run(
                ["sbx", "cp", f"{project['name']}:{guest_archive}", str(archive)],
                check=False,
            )
            if copy.returncode != 0:
                raise BackupError(f"native backup copy failed: {redact_text(copy.stderr)}")
            run_guest(runner, project["name"], ["rm", "-f", guest_archive])
            members = validate_archive(
                archive, max_uncompressed_gib=int(platform.backup.max_archive_gib)
            )
            archive_sha256 = _sha256(archive)
            archive_bytes = archive.stat().st_size
            archive_members = len(members)
        session_ids: list[str] = []
        session_dir = staging / "sessions"
        if project["backup"]["sessions"]:
            session_ids = opencode.export_sessions(
                runner,
                project["name"],
                project["workspace"]["directory"],
                session_dir,
            )
        git_state = (
            None
            if host_mounted
            else _git_state(runner, project["name"], project["workspace"]["directory"])
        )
        root = Path(repo_root)
        if project_root is not None:
            project_file = config.workspace_manifest_path(project_root)
        else:
            project_file = root / "projects" / f"{project['name']}.yaml"
        opencode_hashes = {
            reference: config.file_sha256(
                config.resolve_config_reference(root, reference, project_root=project_root)
            )
            for reference in project["opencode"]["files"]
        }
        notes = [
            "Hashes prove integrity of captured bytes, not trustworthiness of guest content.",
        ]
        if host_mounted:
            notes.append(
                "Workspace source is host-owned and was not archived; host backup and VCS "
                "are authoritative."
            )
        else:
            notes.append(
                "Credentials, caches and common secret files are excluded; this is not a "
                "lossless archive."
            )
        manifest = {
            "schema_version": BACKUP_SCHEMA,
            "backup_id": backup_id,
            "project": project["name"],
            "sandbox_name": plan.sandbox.name,
            "sandbox_id": plan.sandbox.id,
            "workspace": project["workspace"]["directory"],
            "workspace_backup": "host-skipped" if host_mounted else "guest-archive",
            "created_at": state.now(),
            "tool_versions": {},
            "configuration_hashes": {
                **{env.reference: env.sha256 for env in files},
                "project": config.file_sha256(project_file),
                "opencode": opencode_hashes,
            },
            "git": git_state,
            "categories_included": plan.categories,
            "categories_excluded": list(EXCLUDES),
            "archive": (
                None
                if host_mounted
                else {
                    "path": "backup.tar.gz",
                    "sha256": archive_sha256,
                    "compressed_bytes": archive_bytes,
                    "members": archive_members,
                }
            ),
            "sessions": {
                "count": len(session_ids),
                "ids": session_ids,
                "path": "sessions" if session_ids else None,
            },
            "complete": True,
            "restore_test_status": "not-run",
            "verified_at": None,
            "notes": notes,
        }
        atomic_write_json(staging / "manifest.json", manifest)
        staging.replace(final_dir)
        index = BackupIndex(state)
        index.add(
            {
                "backup_id": backup_id,
                "project": project["name"],
                "path": str(final_dir),
                "created_at": manifest["created_at"],
                "complete": True,
                "restore_test_status": "not-run",
            }
        )
        state.journal("backup.created", {"project": project["name"], "backup_id": backup_id})
        logger.info(
            "created backup: backup_id=%s project=%s sessions=%d",
            backup_id,
            project["name"],
            len(session_ids),
        )
        return BackupResult(
            backup_id=backup_id,
            directory=final_dir,
            manifest=manifest,
            archive_sha256=archive_sha256,
            session_ids=session_ids,
        )
    except Exception as exc:
        logger.info(
            "backup failed: backup_id=%s project=%s error=%s",
            backup_id,
            project["name"],
            redact_text(str(exc)),
        )
        shutil.rmtree(staging, ignore_errors=True)
        raise


def load_manifest(backup_dir: str | Path) -> dict[str, Any]:
    """Load and schema-check a backup manifest."""
    path = Path(backup_dir) / "manifest.json"
    if not path.is_file():
        raise BackupError(f"backup manifest is missing: {path}")
    try:
        manifest = json.loads(path.read_text(encoding="utf-8"))
    except json.JSONDecodeError as exc:
        raise BackupError(f"backup manifest is invalid JSON: {exc}") from exc
    if not isinstance(manifest, dict) or manifest.get("schema_version") != BACKUP_SCHEMA:
        raise BackupError("unsupported or malformed backup manifest")
    return manifest


def validate_backup(backup_dir: str | Path, *, max_uncompressed_gib: int) -> dict[str, Any]:
    """Validate a backup manifest, archive hash and archive members.

    Host-skipped backups have no source archive: the manifest must record
    ``workspace_backup: host-skipped``, a null archive and no source/Git
    categories. Mountless backups still require a present archive matching its
    recorded SHA-256 and archive safety rules.
    """
    directory = Path(backup_dir)
    manifest = load_manifest(directory)
    workspace_backup = manifest.get("workspace_backup", "guest-archive")
    if workspace_backup == "host-skipped":
        if manifest.get("archive") is not None:
            raise BackupError("host-skipped backup manifest must not declare an archive")
        categories = manifest.get("categories_included", [])
        if not isinstance(categories, list) or {"source", "git"} & set(categories):
            raise BackupError("host-skipped backup must not include source or git categories")
        if manifest.get("complete") is not True:
            raise BackupError("backup is not marked complete")
        return manifest
    if workspace_backup != "guest-archive":
        raise BackupError(f"unsupported backup workspace mode: {workspace_backup!r}")
    archive_record = manifest.get("archive")
    if not isinstance(archive_record, dict):
        raise BackupError("backup archive metadata is missing")
    archive = directory / str(archive_record.get("path", "backup.tar.gz"))
    if not archive.is_file():
        raise BackupError("backup archive is missing")
    expected = archive_record.get("sha256")
    if not isinstance(expected, str) or _sha256(archive) != expected:
        raise BackupError("backup archive checksum does not match the manifest")
    validate_archive(archive, max_uncompressed_gib=max_uncompressed_gib)
    if manifest.get("complete") is not True:
        raise BackupError("backup is not marked complete")
    return manifest


def latest_backup_for_project(state: StateStore, project: str) -> dict[str, Any] | None:
    """Return the newest complete backup index entry."""
    entries = [
        entry
        for entry in BackupIndex(state).load()
        if entry.get("project") == project and entry.get("complete")
    ]
    if not entries:
        return None
    return sorted(entries, key=lambda entry: entry.get("created_at", ""))[-1]
