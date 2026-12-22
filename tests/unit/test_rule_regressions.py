"""Regression tests for environment, OpenCode, backup and archive rules."""

from __future__ import annotations

import dataclasses
import hashlib
import io
import json
import tarfile
from pathlib import Path
from typing import Any

import pytest

from sandboxspec.adapters.archive_store import ArchiveStore
from sandboxspec.domain import backup as backup_domain
from sandboxspec.domain.backup import BackupManifestData, BackupPlan, validate_host_skipped_manifest
from sandboxspec.domain.environment import (
    SandboxInfo,
    assert_mountless,
    validate_native_environment,
)
from sandboxspec.domain.errors import BackupError, ConfigError, SecurityBlock
from sandboxspec.domain.opencode import (
    find_local_provider_base_urls,
    managed_config_matches,
    merge_json,
    prepare_composed_config,
    resolve_settings_strings,
)
from sandboxspec.domain.operations import WorkspaceMountMode

_NON_LOOPBACK = "192.0.2.1"
_MANIFEST_KEYS = [
    "schema_version",
    "backup_id",
    "project",
    "sandbox_name",
    "sandbox_id",
    "workspace",
    "workspace_backup",
    "created_at",
    "tool_versions",
    "configuration_hashes",
    "git",
    "categories_included",
    "categories_excluded",
    "archive",
    "sessions",
    "complete",
    "restore_test_status",
    "verified_at",
    "notes",
]


def _sandbox_info(**overrides: Any) -> SandboxInfo:
    values: dict[str, Any] = {
        "name": "demo-api",
        "id": "sandbox-id-123",
        "agent": "opencode",
        "state": "running",
        "detached": True,
        "cpus": 4,
        "memory": "8g",
        "ports": (),
        "workspace": None,
        "host_mounts": (),
        "runtime_mounts": (),
        "effective_working_dir": "/home/agent/workspace",
        "secrets": (),
        "mcp_servers": (),
        "network_scope": "sandbox",
        "raw": {},
    }
    values.update(overrides)
    return SandboxInfo(**values)


def _native_env_data(workspace: object) -> dict[str, Any]:
    return {"schemaVersion": "1", "agent": "opencode", "workspace": workspace}


def _manifest_plan(*, host_mounted: bool) -> BackupPlan:
    workspace_mount = WorkspaceMountMode.HOST if host_mounted else WorkspaceMountMode.NONE
    return BackupPlan(
        backup_id="demo-api-20310203t040506z",
        project="demo-api",
        sandbox=_sandbox_info(),
        workspace="/home/agent/workspace/demo-api",
        categories=backup_domain.backup_categories(workspace_mount=workspace_mount),
        session_count=0,
        archive_estimate=backup_domain.backup_archive_estimate(workspace_mount=workspace_mount),
        warnings=[],
        workspace_mount=backup_domain.backup_workspace_mount(workspace_mount=workspace_mount),
    )


def _write_tar(path: Path, entries: list[tuple[tarfile.TarInfo, bytes | None]]) -> Path:
    with tarfile.open(path, "w:gz") as handle:
        for info, data in entries:
            if data is None:
                handle.addfile(info)
            else:
                info.size = len(data)
                handle.addfile(info, io.BytesIO(data))
    return path


def _write_manifest(directory: Path, value: object) -> None:
    (directory / "manifest.json").write_text(json.dumps(value), encoding="utf-8")


@pytest.mark.parametrize(
    ("port", "expected_host"),
    [
        ({"host_ip": _NON_LOOPBACK}, _NON_LOOPBACK),
        ({"host_ip": "", "hostIP": "192.0.2.2"}, "192.0.2.2"),
        ({"host_ip": None, "hostIP": "192.0.2.3"}, "192.0.2.3"),
        (f"{_NON_LOOPBACK}:8080->8080/tcp4", _NON_LOOPBACK),
        ("[::]:8080->8080/tcp4", "::"),
        ("[::1:8080->8080/tcp4", "[::1:8080"),
        ("8080->8080/tcp4", "8080"),
    ],
)
def test_inspected_port_host_ip_variants_preserve_messages(
    port: object, expected_host: str
) -> None:
    findings = assert_mountless(_sandbox_info(ports=(port,)), mode="warn")
    assert [(finding.code, finding.field, finding.message) for finding in findings] == [
        (
            "S05",
            "ports",
            f"sandbox demo-api publishes a port on a non-loopback address: {expected_host}",
        )
    ]


@pytest.mark.parametrize(
    "port",
    [
        "127.0.0.1:8080->8080/tcp4",
        "[::1]:8080->8080/tcp4",
        "::1:8080->8080/tcp4",
        {"host_ip": "localhost"},
    ],
)
def test_inspected_port_loopback_variants_have_no_findings(port: object) -> None:
    assert assert_mountless(_sandbox_info(ports=(port,)), mode="warn") == []


def test_inspected_port_unrecognized_record_message() -> None:
    with pytest.raises(SecurityBlock) as exc:
        assert_mountless(_sandbox_info(ports=(123,)), mode="warn")
    assert str(exc.value) == "sandbox demo-api has an unrecognized port record: 123"


@pytest.mark.parametrize(
    ("workspace", "message"),
    [
        (
            {"path": ".", "zeta": True, "alpha": False, "clone": "yes"},
            "layer: unsupported workspace fields under host contract: alpha, zeta",
        ),
        (
            {"path": ".", "clone": "yes"},
            "layer: workspace.clone must be a boolean",
        ),
        (
            {"path": "${{ env.projectDir }}", "clone": True},
            "layer: workspace clone mode is not a host mount; omit clone under mount: host",
        ),
        (
            {"clone": False},
            "layer: workspace must declare a path string or object",
        ),
        (
            "",
            "layer: workspace must declare a path string or object",
        ),
        (
            "${{ env.projectDir }}",
            "layer: workspace path may not use native variable expressions under the host "
            "mount contract",
        ),
        (
            {"path": "${{ env.projectDir }}", "clone": False},
            "layer: workspace path may not use native variable expressions under the host "
            "mount contract",
        ),
    ],
)
def test_host_workspace_declaration_validation_order_and_messages(
    tmp_path: Path, workspace: object, message: str
) -> None:
    project = tmp_path / "project"
    project.mkdir()
    env_path = project / ".sandbox" / "project.sbxenv.yaml"
    with pytest.raises(SecurityBlock) as exc:
        validate_native_environment(
            _native_env_data(workspace),
            "layer",
            host_root=project,
            env_path=env_path,
        )
    assert str(exc.value) == message


def test_exposure_findings_preserve_rule_order_and_messages() -> None:
    data = {
        "schemaVersion": "1",
        "agent": "opencode",
        "additionalWorkspaces": [],
        "lifecycle": {},
        "bindings": {},
        "secrets": {
            "z": {"command": "cmd", "value": "v"},
            "a": {"ref": "vault://x", "value": "v"},
        },
        "registries": {
            "reg": {
                "username": {"command": "user-cmd", "value": "user-val"},
                "secret": {"command": "secret-cmd", "value": "secret-val"},
                "command": "root-cmd",
                "value": "root-val",
            }
        },
    }
    findings = validate_native_environment(data, "layer.sbxenv.yaml", mode="warn")
    assert [(finding.code, finding.field, finding.message) for finding in findings] == [
        (
            "S02",
            "additionalWorkspaces",
            "additional workspaces expose host directories to the sandbox",
        ),
        (
            "S07",
            "lifecycle",
            "host lifecycle commands execute on the host with operator privileges",
        ),
        (
            "S03",
            "bindings",
            "credential bindings merge global credential injection approvals",
        ),
        ("S06", "secrets.z.value", "literal secret values are exposed in managed files"),
        ("S07", "secrets.z.command", "host command secret sources execute on the host"),
        ("S06", "secrets.a.value", "literal secret values are exposed in managed files"),
        (
            "S06",
            "secrets.a.ref",
            "unrecognized vault reference form; native validation will decide",
        ),
        (
            "S06",
            "registries.reg.value",
            "literal registry credentials are exposed in managed files",
        ),
        (
            "S07",
            "registries.reg.command",
            "host command registry credential sources execute on the host",
        ),
        (
            "S06",
            "registries.reg.secret.value",
            "literal registry credentials are exposed in managed files",
        ),
        (
            "S07",
            "registries.reg.secret.command",
            "host command registry credential sources execute on the host",
        ),
        (
            "S06",
            "registries.reg.username.value",
            "literal registry credentials are exposed in managed files",
        ),
        (
            "S07",
            "registries.reg.username.command",
            "host command registry credential sources execute on the host",
        ),
    ]
    assert all(finding.source == "layer.sbxenv.yaml" for finding in findings)


def test_merge_json_preserves_aliasing_order_and_base() -> None:
    base_nested = {"shared": [1]}
    override_nested = {"new": {"deep": True}, "list": [3]}
    base = {"only_base": base_nested, "a": {"b": 1}, "override": "old"}
    override = {"override": "new", "a": {"c": 2}, "added": override_nested}
    merged = merge_json(base, override)
    assert list(merged) == ["only_base", "a", "override", "added"]
    assert merged["only_base"] is base_nested
    assert merged["a"] is not base["a"]
    assert merged["a"] == {"b": 1, "c": 2}
    assert merged["added"] is override_nested
    assert merged["override"] == "new"
    assert base == {"only_base": base_nested, "a": {"b": 1}, "override": "old"}


def test_mismatch_traversal_order_and_observed_type_checks() -> None:
    desired = {
        "a": {"x": 1, "missing": True},
        "b": 2,
        "c": {"y": [1]},
        "d": {"z": 1},
    }
    actual = {
        "a": {"x": 9},
        "c": {"y": [2]},
        "d": [],
    }
    assert managed_config_matches(desired, actual) == [
        "$.a.x: expected 1, observed 9",
        "$.a.missing: missing",
        "$.b: missing",
        "$.c.y: list differs",
        "$.d: expected object",
    ]
    true_value = True
    assert managed_config_matches(true_value, 1) == ["$: expected True, observed 1"]
    assert managed_config_matches([1], {"a": 1}) == ["$: list differs"]
    assert managed_config_matches({"a": 1}, []) == ["$: expected object"]


def test_provider_base_url_walker_depth_first_order_and_settings_scope() -> None:
    node = {
        "a": {
            "settings": {
                "baseURL": "http://a",
                "nested": {"settings": {"baseURL": "http://nested"}},
                "other": {"baseURL": "http://ignored"},
            }
        },
        "ignored": {"baseURL": "http://not-settings"},
        "settings": {
            "baseURL": "http://root",
            "list": [{"settings": {"baseURL": "http://list"}}],
        },
    }
    assert find_local_provider_base_urls(node) == [
        (("a", "settings"), "http://a"),
        (("a", "settings", "nested", "settings"), "http://nested"),
        (("settings",), "http://root"),
        (("settings", "list", "0", "settings"), "http://list"),
    ]


def test_resolve_settings_strings_paths_and_first_error_order() -> None:
    value = {
        "second": {"list": ["plain", "${MISSING_B}"]},
        "first": "${MISSING_A}",
    }
    with pytest.raises(ConfigError) as exc:
        resolve_settings_strings(value, {}, "providers.p.settings")
    assert str(exc.value) == (
        "providers.p.settings.second.list[1] references undefined variable: MISSING_B"
    )
    reordered = {
        "first": "${MISSING_A}",
        "second": {"list": ["plain", "${MISSING_B}"]},
    }
    with pytest.raises(ConfigError) as exc_other:
        resolve_settings_strings(reordered, {}, "providers.p.settings")
    assert str(exc_other.value) == (
        "providers.p.settings.first references undefined variable: MISSING_A"
    )
    resolved = resolve_settings_strings(
        {"items": ["${HOST}", {"url": "http://${HOST}:1"}], "fixed": 5},
        {"HOST": "127.0.0.1"},
        "providers.p.settings",
    )
    assert resolved == {
        "items": ["127.0.0.1", {"url": "http://127.0.0.1:1"}],
        "fixed": 5,
    }


def test_opencode_token_only_and_no_rescan_parity() -> None:
    private_key = "-----BEGIN RSA PRIVATE KEY-----"
    composed = {
        "providers": {
            "local": {
                "settings": {
                    "apiKey": "${API_KEY}",
                    "note": private_key,
                }
            }
        }
    }
    result = prepare_composed_config(
        composed,
        inference_mode="hosted",
        variables={"API_KEY": "sk-abcdefghijklmnopqrstuvwx"},
    )
    assert result["providers"]["local"]["settings"]["apiKey"] == "sk-abcdefghijklmnopqrstuvwx"
    assert result["providers"]["local"]["settings"]["note"] == private_key


def test_manifest_section_order_and_session_id_passthrough() -> None:
    plan = _manifest_plan(host_mounted=False)
    session_ids = ["s1"]
    data = BackupManifestData(
        created_at="2031-02-03T04:05:06Z",
        configuration_hashes={"project": "b"},
        git_state={"branch": "main", "head": "abc123", "dirty": False},
        archive_sha256="d" * 64,
        archive_bytes=12,
        archive_members=2,
        session_ids=session_ids,
    )
    manifest = backup_domain.build_backup_manifest(plan, data)
    assert list(manifest) == _MANIFEST_KEYS
    assert list(manifest["archive"]) == ["path", "sha256", "compressed_bytes", "members"]
    assert list(manifest["sessions"]) == ["count", "ids", "path"]
    assert manifest["sessions"]["ids"] is session_ids
    assert manifest["archive"] == {
        "path": "backup.tar.gz",
        "sha256": "d" * 64,
        "compressed_bytes": 12,
        "members": 2,
    }
    tuple_manifest = backup_domain.build_backup_manifest(
        plan, dataclasses.replace(data, session_ids=("s1", "s2"))
    )
    assert tuple_manifest["sessions"] == {
        "count": 2,
        "ids": ["s1", "s2"],
        "path": "sessions",
    }
    host_manifest = backup_domain.build_backup_manifest(_manifest_plan(host_mounted=True), data)
    assert list(host_manifest) == _MANIFEST_KEYS
    assert host_manifest["archive"] is None
    assert host_manifest["sessions"] == {"count": 1, "ids": ["s1"], "path": "sessions"}


def test_host_skipped_validation_precedence() -> None:
    base = {
        "schema_version": 1,
        "workspace_backup": "host-skipped",
        "archive": None,
        "categories_included": ["sessions", "configuration"],
        "complete": True,
    }
    with pytest.raises(BackupError) as archive_first:
        validate_host_skipped_manifest(
            {
                **base,
                "archive": {"path": "backup.tar.gz"},
                "categories_included": ["source"],
                "complete": False,
            }
        )
    assert str(archive_first.value) == "host-skipped backup manifest must not declare an archive"
    with pytest.raises(BackupError) as categories_second:
        validate_host_skipped_manifest({**base, "categories_included": ["git"], "complete": False})
    assert str(categories_second.value) == (
        "host-skipped backup must not include source or git categories"
    )
    with pytest.raises(BackupError) as complete_third:
        validate_host_skipped_manifest({**base, "complete": False})
    assert str(complete_third.value) == "backup is not marked complete"
    validate_host_skipped_manifest(base)


def test_archive_member_validation_precedence_and_error_causes(tmp_path: Path) -> None:
    archive = ArchiveStore()
    duplicate_special = tarfile.TarInfo("./workspace/a.txt")
    duplicate_special.type = tarfile.FIFOTYPE
    duplicate_path = _write_tar(
        tmp_path / "duplicate.tar.gz",
        [
            (tarfile.TarInfo("workspace/a.txt"), b"x"),
            (duplicate_special, None),
        ],
    )
    with pytest.raises(BackupError) as duplicate_error:
        archive.validate_archive(duplicate_path, max_uncompressed_gib=1)
    assert str(duplicate_error.value) == "archive contains a duplicate path: './workspace/a.txt'"
    assert duplicate_error.value.__cause__ is None

    special_info = tarfile.TarInfo("pipe")
    special_info.type = tarfile.FIFOTYPE
    special = _write_tar(tmp_path / "special.tar.gz", [(special_info, None)])
    with pytest.raises(BackupError) as special_error:
        archive.validate_archive(special, max_uncompressed_gib=1)
    assert str(special_error.value) == "archive contains a special file: 'pipe'"
    assert special_error.value.__cause__ is None

    link_info = tarfile.TarInfo("link")
    link_info.type = tarfile.SYMTYPE
    link_info.linkname = "/etc/passwd"
    link = _write_tar(tmp_path / "link.tar.gz", [(link_info, None)])
    with pytest.raises(BackupError) as link_error:
        archive.validate_archive(link, max_uncompressed_gib=1)
    assert str(link_error.value) == "archive link escapes the workspace: 'link' -> '/etc/passwd'"
    assert link_error.value.__cause__ is None


def test_archive_traversal_precedes_size_and_invalid_tar_cause(tmp_path: Path) -> None:
    archive = ArchiveStore()
    traversal = _write_tar(
        tmp_path / "traversal.tar.gz",
        [(tarfile.TarInfo("../evil"), b"0123456789")],
    )
    with pytest.raises(BackupError) as traversal_error:
        archive.validate_archive(traversal, max_uncompressed_gib=0)
    assert str(traversal_error.value) == "archive entry escapes the workspace: '../evil'"

    invalid = tmp_path / "invalid.tar.gz"
    invalid.write_bytes(b"not a tar archive")
    with pytest.raises(BackupError) as invalid_error:
        archive.validate_archive(invalid, max_uncompressed_gib=1)
    assert str(invalid_error.value).startswith("invalid tar archive:")
    assert isinstance(invalid_error.value.__cause__, tarfile.TarError)


def test_archive_manifest_read_error_cause(tmp_path: Path) -> None:
    directory = tmp_path / "backup"
    directory.mkdir()
    (directory / "manifest.json").write_text("not json", encoding="utf-8")
    with pytest.raises(BackupError) as exc:
        ArchiveStore().load_manifest(directory)
    assert str(exc.value).startswith("backup manifest is invalid JSON:")
    assert isinstance(exc.value.__cause__, json.JSONDecodeError)


def test_archive_guest_manifest_path_default_stringification_and_checksum_order(
    tmp_path: Path,
) -> None:
    archive = ArchiveStore()
    directory = tmp_path / "backup"
    directory.mkdir()
    tar_path = _write_tar(
        directory / "backup.tar.gz",
        [(tarfile.TarInfo("workspace/a.txt"), b"hello")],
    )
    digest = hashlib.sha256(tar_path.read_bytes()).hexdigest()
    default_path_manifest = {
        "schema_version": 1,
        "complete": True,
        "workspace_backup": "guest-archive",
        "archive": {"sha256": digest},
    }
    _write_manifest(directory, default_path_manifest)
    assert archive.validate_backup(directory, max_uncompressed_gib=1) == default_path_manifest

    stringified_path = _write_tar(
        directory / "123",
        [(tarfile.TarInfo("workspace/a.txt"), b"hello")],
    )
    stringified_digest = hashlib.sha256(stringified_path.read_bytes()).hexdigest()
    stringified_manifest = {
        "schema_version": 1,
        "complete": True,
        "workspace_backup": "guest-archive",
        "archive": {"path": 123, "sha256": stringified_digest},
    }
    _write_manifest(directory, stringified_manifest)
    assert archive.validate_backup(directory, max_uncompressed_gib=1) == stringified_manifest

    missing_archive = {
        **stringified_manifest,
        "archive": {"path": "missing.tar.gz", "sha256": 5},
    }
    _write_manifest(directory, missing_archive)
    with pytest.raises(BackupError) as missing_error:
        archive.validate_backup(directory, max_uncompressed_gib=1)
    assert str(missing_error.value) == "backup archive is missing"

    wrong_sha = {**stringified_manifest, "archive": {"path": 123, "sha256": "0" * 64}}
    _write_manifest(directory, wrong_sha)
    with pytest.raises(BackupError) as checksum:
        archive.validate_backup(directory, max_uncompressed_gib=1)
    assert str(checksum.value) == "backup archive checksum does not match the manifest"

    invalid_sha_type = {**stringified_manifest, "archive": {"path": 123, "sha256": 5}}
    _write_manifest(directory, invalid_sha_type)
    with pytest.raises(BackupError) as bad_sha:
        archive.validate_backup(directory, max_uncompressed_gib=1)
    assert str(bad_sha.value) == "backup archive checksum does not match the manifest"
