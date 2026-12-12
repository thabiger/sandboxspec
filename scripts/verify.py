"""Read-only verification of a commissioned project and host baseline."""

from __future__ import annotations

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import argparse
import json
from collections.abc import Sequence
from dataclasses import dataclass, field
from typing import Any

from lib import cli, config, environment, guest, opencode, policy, security, settings
from lib.errors import Cancelled
from lib.runner import redact_text
from lib.state import utc_now
from scripts import provision


@dataclass
class Check:
    name: str
    status: str
    detail: str = ""


@dataclass
class VerifyReport:
    project: str
    checks: list[Check] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)

    def add(self, name: str, status: str, detail: str = "") -> None:
        self.checks.append(Check(name, status, detail))

    @property
    def failed(self) -> bool:
        return any(check.status == "FAIL" for check in self.checks)


def _read_guest_config(runner, sandbox: str) -> tuple[dict[str, Any] | None, str | None]:
    result = guest.run_guest(runner, sandbox, ["cat", "/home/agent/.config/opencode/opencode.json"])
    if result.returncode != 0:
        return None, "guest config unreadable or sandbox stopped"
    try:
        payload = json.loads(result.stdout)
    except json.JSONDecodeError:
        return None, "guest config is not valid JSON"
    if not isinstance(payload, dict):
        return None, "guest config is not a JSON object"
    return payload, None


def _secret_warnings(runner, project: dict[str, Any]) -> list[str]:
    if project["inference"]["mode"] != "local-only":
        return []
    result = runner.run(["sbx", "secret", "ls", "--json"], check=False)
    if result.returncode != 0:
        return ["could not inspect native secret scopes"]
    try:
        payload = json.loads(result.stdout)
    except json.JSONDecodeError:
        return ["could not parse native secret metadata"]
    warnings: list[str] = []
    for entry in payload.get("custom_secrets", []) if isinstance(payload, dict) else []:
        if not isinstance(entry, dict):
            continue
        if entry.get("scope") == "global" and "opencode.ai" in (entry.get("targets") or []):
            warnings.append(
                "a global opencode.ai custom secret still exists; local-only access relies on "
                "sandbox-scoped deny rules and should be rescoped with impact review"
            )
    return warnings


def verify(project_name: str) -> VerifyReport:
    context = provision.load_context(project_name)
    report = VerifyReport(project=project_name)
    info = environment.find_sandbox(context.runner, project_name)
    if info is None:
        report.add("sandbox identity", "FAIL", "sandbox does not exist")
        return report
    sandbox = environment.inspect_sandbox(context.runner, project_name)
    report.add("sandbox identity", "PASS", f"{sandbox.name} ({sandbox.id}), state {sandbox.state}")
    try:
        environment.assert_project_identity(
            sandbox,
            context.project,
            expected_id=(context.receipt or {}).get("sandbox", {}).get("id"),
        )
        report.add("mountless and loopback", "PASS", "no host/runtime mounts; loopback ports only")
    except Exception as exc:  # noqa: BLE001
        report.add("mountless and loopback", "FAIL", redact_text(str(exc)))
    try:
        metadata = settings.load_metadata(context.runner, settings.platform_keys(context.platform))
        issues = security.check_platform_assertions(context.platform, metadata)
        if issues:
            report.add(
                "host baseline",
                "FAIL",
                "; ".join(f"[{issue.code}] {issue.message}" for issue in issues),
            )
        else:
            report.add("host baseline", "PASS", "mandatory effective settings satisfied")
    except Exception as exc:  # noqa: BLE001
        report.add("host baseline", "FAIL", redact_text(str(exc)))
    try:
        native_rules = policy.load_native_rules(context.runner)
        plan = provision._policy_plan(context, native_rules)  # noqa: SLF001
        if plan.conflicts:
            report.add("network policy", "FAIL", "; ".join(plan.conflicts))
        elif plan.unmanaged:
            report.add(
                "network policy",
                "FAIL",
                f"{len(plan.unmanaged)} unmanaged sandbox-scoped rule(s) require review",
            )
        else:
            report.add("network policy", "PASS", "no conflicts or managed-rule drift")
        violations = policy.verify_policy(context.runner, project_name, context.composed)
        if violations:
            report.add(
                "effective policy decisions",
                "FAIL",
                "; ".join(violation.reason for violation in violations),
            )
        else:
            report.add("effective policy decisions", "PASS", "all desired allow/deny decisions match")
        expected_owned = policy.matching_owned_rule_ids(native_rules, context.composed, project_name)
        receipt_owned = set((context.receipt or {}).get("policy", {}).get("owned_rule_ids", []))
        missing_owned = [rule_id for rule_id in expected_owned if rule_id not in receipt_owned]
        if missing_owned:
            report.add(
                "policy ownership",
                "FAIL",
                f"{len(missing_owned)} effective managed rule(s) are absent from the receipt",
            )
        else:
            report.add("policy ownership", "PASS", "all effective managed rules are recorded")
    except Exception as exc:  # noqa: BLE001
        report.add("network policy", "FAIL", redact_text(str(exc)))
    if context.receipt is None:
        report.add("ownership receipt", "FAIL", "no receipt; identity cannot be established")
    else:
        hashes = context.receipt.get("config_hashes", {})
        current_env = {env.reference: env.sha256 for env in context.files}
        if hashes.get("environment") != current_env:
            report.add("configuration drift", "FAIL", "native environment layer hash changed")
        else:
            report.add("configuration drift", "PASS", "native environment hashes match the receipt")
        current_opencode = config.file_sha256_str(json.dumps(context.opencode_config, indent=2, sort_keys=True))
        if hashes.get("opencode") != current_opencode:
            report.add("OpenCode intent", "FAIL", "desired OpenCode config hash changed since commission")
        else:
            report.add("OpenCode intent", "PASS", "desired OpenCode config hash matches the receipt")
    guest_config, guest_config_error = _read_guest_config(context.runner, project_name)
    if guest_config is None:
        report.add("guest OpenCode config", "SKIP", guest_config_error or "unreadable")
    else:
        mismatches = opencode.managed_config_matches(context.opencode_config, guest_config)
        if mismatches:
            report.add(
                "guest OpenCode config",
                "FAIL",
                "managed configuration drift: " + "; ".join(mismatches[:3]),
            )
        else:
            preserved = sorted(set(guest_config) - set(context.opencode_config))
            detail = "managed keys match"
            if preserved:
                detail += "; preserved native keys: " + ", ".join(preserved)
            report.add("guest OpenCode config", "PASS", detail)
    report.warnings.extend(_secret_warnings(context.runner, context.project))
    for issue in context.security_issues:
        report.add("composition security", "FAIL", f"[{issue.code}] {issue.message}")
    if not context.security_issues:
        report.add("composition security", "PASS", "local-only and scope assertions satisfied")
    return report


def format_report(report: VerifyReport) -> str:
    lines = [f"Verification report for {report.project}:"]
    for check in report.checks:
        lines.append(f"  [{check.status}] {check.name}: {check.detail}")
    for warning in report.warnings:
        lines.append(f"  WARNING: {redact_text(warning)}")
    return "\n".join(lines)


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="verify.py")
    parser.add_argument("--project", default=cli.project_from_environment())
    args = parser.parse_args(argv)
    if not args.project:
        raise Cancelled("PROJECT is required")
    report = verify(args.project)
    print(format_report(report))
    state = cli.build_state()
    path = state.write_evidence(
        f"verify-{args.project}-{utc_now().replace(':', '')}.json",
        {
            "project": report.project,
            "at": utc_now(),
            "checks": [check.__dict__ for check in report.checks],
            "warnings": report.warnings,
        },
    )
    print(f"Evidence: {path}")
    return 5 if report.failed else 0


if __name__ == "__main__":
    raise SystemExit(cli.run_cli(main))
