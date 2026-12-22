from __future__ import annotations

import json
import os
import stat
import subprocess
import sys
from pathlib import Path

from tests.fake_runner import settings_payload

FAKE_SBX = r"""#!/usr/bin/env python3
import json, os, sys
scenario = json.load(open(os.environ["FAKE_SBX_SCENARIO"], encoding="utf-8"))
args = sys.argv[1:]
with open(os.environ["FAKE_SBX_CALLS"], "a", encoding="utf-8") as handle:
    handle.write(json.dumps(args) + "\n")
if args[:2] == ["settings", "ls"]:
    print(json.dumps(scenario["settings"]))
elif args[:2] == ["settings", "get"]:
    key = args[2]
    record = scenario["by_key"].get(key)
    if record is None:
        sys.exit(1)
    print(json.dumps(record))
elif args[:2] == ["policy", "ls"]:
    print(json.dumps(scenario["policy"]))
elif args[:2] == ["policy", "check"]:
    print(
        json.dumps(
            {
                "allowed": False,
                "target": args[-1],
                "context": "sandbox",
                "rule": "default-deny",
            }
        )
    )
elif args[:2] == ["env", "plan"]:
    print(scenario["env_plan"])
elif args[:2] == ["ls", "--format"]:
    print(json.dumps(scenario.get("sandboxes", [])))
elif args[:3] == ["env", "create"]:
    print("created")
else:
    pass
"""


def _scenario(tmp_path: Path) -> tuple[Path, Path, Path]:
    records = settings_payload()
    visible = [item for item in records if item["key"] != "feature.ssh"]
    scenario = {
        "settings": visible,
        "by_key": {item["key"]: item for item in records},
        "policy": {
            "rules": [
                {
                    "id": "default-deny-all",
                    "name": "default-deny-all",
                    "policy_id": "default-deny-all",
                    "scope": "global",
                    "applies_to": "all",
                    "resource_type": "network",
                    "decision": "deny",
                    "resources": ["**"],
                    "protocols": ["tcp", "udp"],
                    "origin": "local",
                    "layer": "local",
                    "status": "active",
                    "editable": False,
                    "sandbox_id": None,
                }
            ]
        },
        "env_plan": "ENVIRONMENT\n  Name: demo-api\n\nSANDBOX\n  + demo-api\n",
        "sandboxes": [],
    }
    path = tmp_path / "scenario.json"
    path.write_text(json.dumps(scenario), encoding="utf-8")
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    sbx = bin_dir / "sbx"
    sbx.write_text(FAKE_SBX, encoding="utf-8")
    sbx.chmod(sbx.stat().st_mode | stat.S_IXUSR)
    calls = tmp_path / "calls.jsonl"
    return path, bin_dir, calls


def _invoke(  # noqa: PLR0913, PLR0917  test process-invocation helper
    tmp_path: Path,
    scenario: Path,
    bin_dir: Path,
    calls: Path,
    extra_env: dict[str, str],
    script_args: list[str] | None = None,
) -> subprocess.CompletedProcess[str]:
    repo = Path(__file__).resolve().parents[2]
    env = dict(os.environ)
    env["PATH"] = f"{bin_dir}:{env['PATH']}"
    env["PYTHONPATH"] = str(repo / "src")
    env["SANDBOXSPEC_CONFIG"] = str(tmp_path / "user-config")
    env["SANDBOXSPEC_STATE"] = str(tmp_path / "state")
    env["FAKE_SBX_SCENARIO"] = str(scenario)
    env["FAKE_SBX_CALLS"] = str(calls)
    env.pop("PROJECT", None)
    env.pop("BACKUP", None)
    env.pop("SANDBOXSPEC_CATALOG", None)
    env.update(extra_env)
    return subprocess.run(  # noqa: S603  test launches local module interpreter
        [sys.executable, "-m", "sandboxspec", *(script_args or [])],
        cwd=repo,
        env=env,
        text=True,
        capture_output=True,
        check=False,
    )


def _run(  # noqa: PLR0913, PLR0917  test process-invocation helper
    tmp_path: Path,
    scenario: Path,
    bin_dir: Path,
    calls: Path,
    extra_env: dict[str, str],
    script_args: list[str] | None = None,
) -> str:
    completed = _invoke(tmp_path, scenario, bin_dir, calls, extra_env, script_args)
    assert completed.returncode == 0, completed.stderr
    return completed.stdout


def test_platform_plan_with_fake_native_tool(tmp_path: Path) -> None:
    scenario, bin_dir, calls = _scenario(tmp_path)
    output = _run(tmp_path, scenario, bin_dir, calls, {}, ["host", "plan"])
    assert "Host baseline plan" in output
    assert "plan hash:" in output
    text = calls.read_text(encoding="utf-8")
    assert '"settings", "set"' not in text
    assert "feature.ssh" in text


def test_project_plan_with_fake_native_tool(tmp_path: Path) -> None:
    scenario, bin_dir, calls = _scenario(tmp_path)
    output = _run(
        tmp_path,
        scenario,
        bin_dir,
        calls,
        {"PROJECT": "demo-api"},
        ["plan"],
    )
    assert "Project provisioning plan" in output
    assert "Native `sbx env plan` output" in output
    text = calls.read_text(encoding="utf-8")
    assert '"env", "plan"' in text
    assert '"env", "create"' not in text


def test_cli_help_unknown_command_and_config_path_exit_codes(tmp_path: Path) -> None:
    scenario, bin_dir, calls = _scenario(tmp_path)

    help_run = _invoke(tmp_path, scenario, bin_dir, calls, {}, ["--help"])
    assert help_run.returncode == 0
    assert help_run.stdout.startswith("usage: sandboxspec <command> [options]\n")
    assert help_run.stderr == ""

    unknown = _invoke(tmp_path, scenario, bin_dir, calls, {}, ["not-a-command"])
    assert unknown.returncode == 2
    assert unknown.stdout == ""
    assert unknown.stderr.startswith("error: unknown command: not-a-command\n")
    assert "usage: sandboxspec <command> [options]" in unknown.stderr

    path_run = _invoke(tmp_path, scenario, bin_dir, calls, {}, ["config", "path"])
    assert path_run.returncode == 0
    config_root = (tmp_path / "user-config").resolve()
    assert path_run.stdout == f"{config_root}\nexists: no\n"
    assert path_run.stderr == ""


def test_host_check_and_verify_contract_with_fake_native_tool(tmp_path: Path) -> None:
    scenario, bin_dir, calls = _scenario(tmp_path)
    check = _invoke(tmp_path, scenario, bin_dir, calls, {}, ["host", "check"])
    assert check.returncode == 0
    assert check.stdout == "Host baseline checks passed.\n"
    assert check.stderr == ""

    verify = _invoke(tmp_path, scenario, bin_dir, calls, {}, ["verify", "--project", "demo-api"])
    assert verify.returncode == 5
    assert verify.stdout.startswith("Verification report for demo-api:\n")
    assert "  [FAIL] sandbox identity: sandbox does not exist\n" in verify.stdout
    assert verify.stderr == ""
    evidence_files = sorted((tmp_path / "state" / "evidence").glob("verify-demo-api-*.json"))
    assert len(evidence_files) == 1


def test_invalid_project_and_init_list_with_fake_native_tool(tmp_path: Path) -> None:
    scenario, bin_dir, calls = _scenario(tmp_path)
    missing = _invoke(
        tmp_path, scenario, bin_dir, calls, {}, ["plan", "--project", "missing-project"]
    )
    assert missing.returncode == 2
    assert missing.stdout == ""
    assert missing.stderr == (
        "error: project composition not found: projects/missing-project.yaml or "
        ".sandbox/sandbox.yaml\n"
    )

    listing = _invoke(tmp_path, scenario, bin_dir, calls, {}, ["init", "--list-templates"])
    assert listing.returncode == 0
    assert listing.stderr == ""
    assert "Templates:" in listing.stdout
    assert "python" in listing.stdout
    assert "[shipped]" in listing.stdout
