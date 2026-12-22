"""Focused tests for centralized CLI presentation."""

from __future__ import annotations

import argparse
import ast
from pathlib import Path
from types import SimpleNamespace

from sandboxspec.adapters import native_runner
from sandboxspec.adapters.sbx_guest import SbxGuestGateway
from sandboxspec.domain import scaffold as scaffold_domain
from sandboxspec.domain import secrets
from sandboxspec.domain import settings as domain_settings
from sandboxspec.domain.catalog import CatalogEntry
from sandboxspec.domain.errors import ConfigError
from sandboxspec.domain.guardrails import GuardrailFinding
from sandboxspec.domain.scaffold import InitSelection
from sandboxspec.entrypoints import cli, presentation
from sandboxspec.services import connect_project, discover_capabilities, host_baseline, receipts
from sandboxspec.services.ports import GuestGateway

_ROOT = Path(__file__).resolve().parents[2] / "src" / "sandboxspec"
_SAMPLE_SECRET = "".join(["sk-", "abcdefghijklmnopqrstuvwxyz"])


def test_backup_completion_formatter_exact_bytes_and_host_skipped() -> None:
    guest = SimpleNamespace(
        backup_id="demo-api-20310203t040506z",
        directory=Path("/state/backups/demo-api"),
        archive_sha256="c" * 64,
        session_ids=["s1", "s2"],
    )
    assert presentation.format_backup_completion(guest) == (
        "\nBackup complete: demo-api-20310203t040506z\n"
        "Directory: /state/backups/demo-api\n"
        f"Archive sha256: {'c' * 64}\n"
        "Sessions exported: 2\n"
        "Restore status: not-run. A checksum is not a tested recovery."
    )
    host = SimpleNamespace(
        backup_id="host-backup-1",
        directory="/state/backups/host-backup-1",
        archive_sha256=None,
        session_ids=[],
    )
    assert presentation.format_backup_completion(host) == (
        "\nBackup complete: host-backup-1\n"
        "Directory: /state/backups/host-backup-1\n"
        "Archive: not created (host-owned workspace source skipped)\n"
        "Sessions exported: 0\n"
        "Restore status: not-run. A checksum is not a tested recovery."
    )


def test_provision_and_reconcile_result_blocks_order_and_redaction() -> None:
    warning = GuardrailFinding("S02", "workspace", f"secret {_SAMPLE_SECRET}", "environment")
    second = GuardrailFinding("S05", "ports", "non-loopback", "inspect")
    provision = SimpleNamespace(
        sandbox_id="sandbox-id-123",
        warnings=[warning, second],
        inherited_rule_ids=["rule-a", "rule-b"],
    )
    rendered = presentation.format_provision_result("demo-api", provision)
    assert rendered == (
        "\nProvisioned demo-api (sandbox-id-123).\n"
        "WARNING: [S02] workspace: secret <redacted> (environment)\n"
        "WARNING: [S05] ports: non-loopback (inspect)\n"
        "Inherited/kit policy rules observed (not owned): rule-a, rule-b\n"
        "Live GUI and functional acceptance remain operator-run steps."
    )
    assert _SAMPLE_SECRET not in rendered
    minimal = SimpleNamespace(sandbox_id="sandbox-id-123", warnings=[], inherited_rule_ids=[])
    assert presentation.format_provision_result("demo-api", minimal) == (
        "\nProvisioned demo-api (sandbox-id-123).\n"
        "Live GUI and functional acceptance remain operator-run steps."
    )
    reconcile = SimpleNamespace(warnings=[second], inherited_rule_ids=["rule-a"])
    assert presentation.format_reconcile_result("demo-api", reconcile) == (
        "\nReconciled supported mutable changes for demo-api.\n"
        "WARNING: [S05] ports: non-loopback (inspect)\n"
        "Inherited/kit policy rules observed (not owned): rule-a"
    )
    no_changes = SimpleNamespace(warnings=[], inherited_rule_ids=[])
    assert presentation.format_reconcile_result("demo-api", no_changes) == (
        "\nReconciled supported mutable changes for demo-api."
    )


def test_remove_restore_evidence_init_and_warning_formatters_exact() -> None:
    finding = GuardrailFinding("S02", "workspace", f"host {_SAMPLE_SECRET}", "environment")
    expected_warning = "WARNING: [S02] workspace: host <redacted> (environment)"
    assert presentation.format_guardrail_warning(finding) == expected_warning
    assert presentation.format_guardrail_warnings([finding]) == [expected_warning]
    assert presentation.format_connect_identity_warnings([finding]) == [expected_warning]
    assert presentation.format_remove_result(SimpleNamespace(project="demo-api")) == (
        "\nRemoved demo-api. Backups and audit evidence were retained."
    )
    restore = SimpleNamespace(
        backup_id="backup-1", target_name="demo-go", sandbox_id="sandbox-id-123"
    )
    assert presentation.format_restore_result(restore) == (
        "\nRestored backup-1 into demo-go (sandbox-id-123).\n"
        "Restore is not verified until tests, hashes and application checks pass."
    )
    assert (
        presentation.format_evidence_line(Path("/state/evidence/verify.json"))
        == "Evidence: /state/evidence/verify.json"
    )
    selection = InitSelection(
        template="python",
        profiles=("base", "local-only"),
        connection="managed-server",
        host_workspace=True,
        inference_mode="hosted",
    )
    assert presentation.format_init_summary(selection, "host") == (
        "Selected init configuration:\n"
        "  template: python\n"
        "  inference: hosted\n"
        "  profiles: base, local-only\n"
        "  connection: managed-server\n"
        "  workspace mount: host"
    )


def test_interactive_template_and_profile_listing_line_formatters() -> None:
    template = CatalogEntry("templates", "python", Path("/templates/python.yaml"), "shipped")
    assert presentation.format_template_detection([], []) == [
        "No template detection pattern matched this project."
    ]
    match = scaffold_domain.TemplateMatch("python", "shipped", 10, ("pyproject.toml",))
    assert presentation.format_template_detection([match], [match]) == [
        "Detected template: python (matched: pyproject.toml)"
    ]
    other = scaffold_domain.TemplateMatch("rust", "user", 10, ("Cargo.toml",))
    assert presentation.format_template_detection([match, other], [match, other]) == [
        "Multiple templates match this project: python (pyproject.toml), rust (Cargo.toml)"
    ]
    assert presentation.format_template_detection([match], []) == []
    assert (
        presentation.format_template_listing_line(
            1,
            template,
            description="Python tooling",
            detect_text=" (detects: pyproject.toml; priority 10)",
        )
        == "  1. python [shipped] Python tooling (detects: pyproject.toml; priority 10)"
    )
    assert (
        presentation.format_template_listing_line(2, template, description="Python tooling")
        == "  2. python [shipped] Python tooling"
    )
    assert (
        presentation.format_template_listing_line(3, template, error="bad template")
        == "  3. python [shipped] [invalid: bad template]"
    )
    profile = CatalogEntry("profiles", "local-only", Path("/profiles/local-only.yaml"), "shipped")
    assert (
        presentation.format_profile_listing_line(
            1, profile, "Local only", ["selected", "default for local inference"]
        )
        == "  1. local-only [shipped] [selected, default for local inference] Local only"
    )
    assert (
        presentation.format_profile_listing_line(2, profile, "", []) == "  2. local-only [shipped]"
    )
    assert presentation.TEMPLATE_LISTING_HEADING == "Available templates:"
    assert presentation.PROFILE_LISTING_HEADING == "Available profiles:"


def test_shared_parser_helpers_preserve_help_and_defaults() -> None:
    direct = argparse.ArgumentParser(prog="demo.py")
    direct.add_argument("--project", default="env-project")
    direct.add_argument("--confirm-hash")
    direct.add_argument("--backup", default="env-backup")
    shared = cli.build_command_parser("demo.py")
    cli.add_project_argument(shared, default="env-project")
    cli.add_confirm_hash_argument(shared)
    cli.add_backup_argument(shared, default="env-backup")
    assert shared.format_help() == direct.format_help()
    assert vars(shared.parse_args([])) == vars(direct.parse_args([]))
    argv = ["--project", "demo-api", "--confirm-hash", "a" * 64, "--backup", "backup-1"]
    assert vars(shared.parse_args(argv)) == vars(direct.parse_args(argv))


def test_dead_aliases_and_diagnostics_are_removed() -> None:
    assert not hasattr(SbxGuestGateway, "diagnose_vim")
    assert not hasattr(GuestGateway, "diagnose_vim")
    assert not hasattr(connect_project, "ConnectService")
    for name in ("write_provisioned", "update_last_backup", "mark_removed"):
        assert not hasattr(receipts.ReceiptService, name)
    for name in ("format_template_list_rows", "format_profile_list_rows"):
        assert not hasattr(presentation, name)
    assert not hasattr(host_baseline, "_format_setting_plan")
    assert not hasattr(presentation, "_display_argv")
    assert hasattr(receipts.ReceiptService, "write_commissioned")
    assert hasattr(receipts.ReceiptService, "record_backup")
    assert hasattr(receipts.ReceiptService, "write_removed")


def test_shared_setting_and_argv_formatters_have_single_domain_implementation() -> None:
    change = domain_settings.SettingChange(
        "set",
        "k",
        1,
        2,
        "override",
        "int",
        ("sbx", "settings", "set", "k", "2"),
        blocked_reason=f"token {_SAMPLE_SECRET}",
    )
    expected = (
        "  ~ k: 1 -> 2 (source: override)\n"
        "      BLOCKED: token <redacted>\n"
        "      sbx settings set k 2"
    )
    assert domain_settings.format_setting_plan([change]) == expected
    assert presentation.format_setting_plan([change]) == expected
    assert host_baseline.format_setting_plan is domain_settings.format_setting_plan
    assert native_runner.display_argv is secrets.display_argv
    assert presentation.display_argv is secrets.display_argv
    assert discover_capabilities.display_argv is secrets.display_argv
    assert secrets.display_argv(["sbx", "--token", _SAMPLE_SECRET]) == "sbx --token <redacted>"


def _imports(path: Path) -> set[str]:
    tree = ast.parse(path.read_text(encoding="utf-8"))
    modules: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            modules.update(alias.name for alias in node.names)
        elif isinstance(node, ast.ImportFrom) and node.module is not None:
            modules.add(node.module)
    return modules


def test_presentation_and_command_import_boundaries() -> None:
    presentation_imports = _imports(_ROOT / "entrypoints" / "presentation.py")
    sandbox_imports = {name for name in presentation_imports if name.startswith("sandboxspec.")}
    assert sandbox_imports
    assert all(name.startswith("sandboxspec.domain") for name in sandbox_imports)
    assert not presentation_imports & {
        "sandboxspec.adapters",
        "sandboxspec.bootstrap",
        "sandboxspec.config",
        "sandboxspec.services",
    }
    for path in sorted((_ROOT / "entrypoints" / "commands").glob("*.py")):
        if path.name == "__init__.py":
            continue
        imports = _imports(path)
        assert not any(
            name.startswith(("sandboxspec.adapters", "sandboxspec.config")) for name in imports
        ), path.name


def test_commands_use_shared_parser_and_presentation_formatters() -> None:
    command_dir = _ROOT / "entrypoints" / "commands"
    presentation_source = (_ROOT / "entrypoints" / "presentation.py").read_text(encoding="utf-8")
    markers = [
        "Backup complete: ",
        "Provisioned ",
        "Reconciled supported mutable changes",
        "Removed {result.project}",
        "Restored {result.backup_id}",
        "Evidence: ",
        "Selected init configuration:",
        "Available templates:",
        "Available profiles:",
        "Detected template:",
        "Multiple templates match this project:",
        "No template detection pattern matched this project.",
        "WARNING: {finding.display()}",
    ]
    for marker in markers:
        assert marker in presentation_source, marker
    for path in sorted(command_dir.glob("*.py")):
        if path.name == "__init__.py":
            continue
        source = path.read_text(encoding="utf-8")
        assert "ArgumentParser(" not in source, path.name
        assert "build_command_parser(" in source, path.name
        for marker in markers:
            assert marker not in source, (path.name, marker)
    init_source = (command_dir / "init.py").read_text(encoding="utf-8")
    assert "_format_init_summary" not in init_source
    assert "format_init_summary(" in init_source
    assert "format_template_detection(" in init_source
    assert "format_template_listing_line(" in init_source
    assert "format_profile_listing_line(" in init_source


def test_cli_error_mapping_is_single_table_with_mro_and_override() -> None:
    expected = {
        cli.ConfigError: cli.ExitCode.INVALID_CONFIG,
        cli.CapabilityError: cli.ExitCode.MISSING_CAPABILITY,
        cli.SecurityBlock: cli.ExitCode.SECURITY_BLOCK,
        cli.ConflictError: cli.ExitCode.CONFLICT_OR_DRIFT,
        cli.RuntimeFailure: cli.ExitCode.RUNTIME_FAILURE,
        cli.BackupError: cli.ExitCode.BACKUP_FAILURE,
        cli.Cancelled: cli.ExitCode.CANCELLED,
        cli.AppError: cli.ExitCode.RUNTIME_FAILURE,
    }
    assert expected == cli._ERROR_EXIT_CODE_BY_TYPE
    assert cli.exit_code_for(ConfigError("bad")) == int(cli.ExitCode.INVALID_CONFIG)
    override = ConfigError("overridden")
    override._exit_code_override = int(cli.ExitCode.BACKUP_FAILURE)
    assert cli.exit_code_for(override) == int(cli.ExitCode.BACKUP_FAILURE)
