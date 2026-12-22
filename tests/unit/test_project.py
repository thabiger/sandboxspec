from __future__ import annotations

import json
import shutil
from pathlib import Path
from typing import Any

import yaml

from sandboxspec.adapters.state_store import StateStore
from sandboxspec.domain import network
from sandboxspec.services.project_context import ProjectContext, recreation_reasons
from tests.fake_runner import (
    FakeRunner,
    inspect_payload,
    policy_payload,
    result,
    sandbox_list,
    settings_payload,
)
from tests.support import (
    load_project_context,
    provision_plan,
    reconcile_plan,
    verify_project,
    write_receipt,
)


def _runner(policy_rules: list[dict[str, Any]] | None = None) -> FakeRunner:
    rules = policy_rules or []

    def handler(  # noqa: PLR0911  fake native CLI dispatcher
        argv: list[str], _kwargs: dict[str, Any]
    ):
        if argv[:3] == ["sbx", "env", "plan"]:
            return result(argv, stdout="ENVIRONMENT\n  Name: demo-api\n")
        if argv[:3] == ["sbx", "policy", "ls"]:
            return result(argv, stdout=json.dumps({"rules": rules}))
        if argv[:2] == ["sbx", "ls"]:
            return result(argv, stdout="[]")
        if argv[:2] == ["sbx", "inspect"]:
            return result(argv, stdout=json.dumps(inspect_payload("demo-api")))
        return result(argv)

    return FakeRunner(handler)


def _context(repo_root: Path, tmp_path: Path, runner: FakeRunner | None = None) -> ProjectContext:
    state = StateStore(tmp_path / "state")
    return load_project_context(
        "demo-api",
        root=repo_root,
        state=state,
        runner=runner or _runner(),
    )


def test_load_context_and_provision_plan(repo_root: Path, tmp_path: Path) -> None:
    context = _context(repo_root, tmp_path)
    assert context.project.name == "demo-api"
    assert context.files
    assert context.security_issues == []
    plan = provision_plan(context)
    assert plan.title == "Project provisioning plan"
    assert "Native `sbx env plan` output" in plan.body
    assert len(plan.digest) == 64


def test_recreation_reasons_without_receipt(repo_root: Path, tmp_path: Path) -> None:
    context = _context(repo_root, tmp_path)
    reasons = recreation_reasons(context)
    assert any("no ownership receipt" in reason for reason in reasons)
    assert any("environment layers changed" in reason for reason in reasons)


def test_reconcile_plan_requires_identity(repo_root: Path, tmp_path: Path) -> None:
    context = _context(repo_root, tmp_path)
    plan, reasons = reconcile_plan(context)
    assert plan.title == "Project reconciliation plan"
    assert any("no ownership receipt" in reason for reason in reasons)


def _warn_repo(repo_root: Path, tmp_path: Path) -> Path:
    root = tmp_path / "repo"
    shutil.copytree(repo_root / "config", root / "config")
    shutil.copytree(repo_root / "projects", root / "projects")
    project_path = root / "projects/demo-api.yaml"
    data = yaml.safe_load(project_path.read_text(encoding="utf-8"))
    data["security"] = {"mode": "warn"}
    project_path.write_text(yaml.safe_dump(data), encoding="utf-8")
    env_path = root / "projects/demo-api.sbxenv.yaml"
    env = yaml.safe_load(env_path.read_text(encoding="utf-8"))
    env["workspace"] = "."
    env["kits"] = [{"source": "docker.io/sbx/example@sha256:" + "a" * 64, "args": {"version": "1"}}]
    env_path.write_text(yaml.safe_dump(env), encoding="utf-8")
    return root


def test_warn_mode_plan_receipt_and_declared_kits(repo_root: Path, tmp_path: Path) -> None:
    root = _warn_repo(repo_root, tmp_path)
    state = StateStore(tmp_path / "state")
    context = load_project_context("demo-api", root=root, state=state, runner=_runner())
    assert context.mode == "warn"
    assert any(finding.field == "workspace" for finding in context.warnings)
    plan = provision_plan(context)
    assert "Guardrail mode: warn" in plan.body
    assert "Risk warnings:" in plan.body
    assert "Declared kits:" in plan.body
    assert "docker.io/sbx/example@sha256:" in plan.body
    assert "WARN [S02] workspace" in plan.body
    write_receipt(
        context,
        sandbox_id="sandbox-id-123",
        policy_result=None,
        bootstrap=None,
        status="commissioned",
    )
    receipt = state.read_receipt("demo-api")
    assert receipt is not None
    assert receipt["security_mode"] == "warn"
    assert receipt["kits"][0]["entries"][0]["source"].startswith("docker.io/sbx/example@sha256:")
    assert any(item["field"] == "workspace" for item in receipt["accepted_warnings"])


def test_verify_warn_mode_reports_warnings_not_failures(  # noqa: C901  warn-mode contract test
    repo_root: Path, tmp_path: Path
) -> None:
    root = _warn_repo(repo_root, tmp_path)
    state = StateStore(tmp_path / "state")
    context = load_project_context("demo-api", root=root, state=state, runner=_runner())
    desired = context.composed
    expected: dict[str, bool] = {}
    for rule in desired.all_rules():
        target = network._probe_target(rule.destination)
        expected[target] = rule.decision == "allow"

    def handler(  # noqa: PLR0911  fake native CLI dispatcher
        argv: list[str], _kwargs: dict[str, Any]
    ):
        if argv[:2] == ["sbx", "ls"]:
            return result(argv, stdout=json.dumps(sandbox_list("demo-api")))
        if argv[:2] == ["sbx", "inspect"]:
            return result(
                argv,
                stdout=json.dumps(
                    inspect_payload(
                        "demo-api",
                        workspace="/host/project",
                        host_mounts=["/host"],
                        ports=["127.0.0.1:8080->8080/tcp4"],
                    )
                ),
            )
        if argv[:2] == ["sbx", "settings"]:
            return result(argv, stdout=json.dumps(settings_payload()))
        if argv[:3] == ["sbx", "policy", "ls"]:
            return result(argv, stdout=json.dumps(policy_payload([])))
        if argv[:4] == ["sbx", "policy", "check", "network"]:
            target = argv[-1]
            allowed = expected.get(target, False)
            return result(
                argv,
                stdout=json.dumps(
                    {
                        "allowed": allowed,
                        "target": target,
                        "context": "sandbox:demo-api",
                        "rule": "test",
                        "reason": "",
                    }
                ),
            )
        if argv[:2] == ["sbx", "exec"]:
            return result(argv, code=1, stderr="not running")
        return None

    runner = FakeRunner(handler)
    context = load_project_context("demo-api", root=root, state=state, runner=runner)
    write_receipt(
        context,
        sandbox_id="sandbox-id-123",
        policy_result=None,
        bootstrap=None,
        status="commissioned",
    )
    context = load_project_context("demo-api", root=root, state=state, runner=runner)
    report = verify_project(context)
    assert report.failed is False
    assert any("S02" in warning and "workspace" in warning for warning in report.warnings)
    checks = {check.name: check for check in report.checks}
    assert checks["workspace contract and loopback"].status == "PASS"
    assert "warn mode accepts" in checks["workspace contract and loopback"].detail
    assert checks["security mode"].status == "PASS"
    assert "docker.io/sbx/example@sha256:" in checks["declared kits"].detail
