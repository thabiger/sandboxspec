from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from lib import project
from lib.state import StateStore
from tests.fake_runner import FakeRunner, inspect_payload, result


def _runner(policy_rules: list[dict[str, Any]] | None = None) -> FakeRunner:
    rules = policy_rules or []

    def handler(argv: list[str], _kwargs: dict[str, Any]):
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


def _context(repo_root: Path, tmp_path: Path, runner: FakeRunner | None = None) -> project.ProjectContext:
    state = StateStore(tmp_path / "state")
    return project.load_context(
        "demo-api",
        root=repo_root,
        state=state,
        runner=runner or _runner(),
    )


def test_load_context_and_provision_plan(repo_root: Path, tmp_path: Path) -> None:
    context = _context(repo_root, tmp_path)
    assert context.project["name"] == "demo-api"
    assert context.files
    assert context.security_issues == []
    plan = project.provision_plan(context)
    assert plan.title == "Project provisioning plan"
    assert "Native `sbx env plan` output" in plan.body
    assert len(plan.digest) == 64


def test_recreation_reasons_without_receipt(repo_root: Path, tmp_path: Path) -> None:
    context = _context(repo_root, tmp_path)
    reasons = project.recreation_reasons(context)
    assert any("no ownership receipt" in reason for reason in reasons)
    assert any("environment layers changed" in reason for reason in reasons)


def test_reconcile_plan_requires_identity(repo_root: Path, tmp_path: Path) -> None:
    context = _context(repo_root, tmp_path)
    plan, reasons = project.reconcile_plan(context)
    assert plan.title == "Project reconciliation plan"
    assert any("no ownership receipt" in reason for reason in reasons)
