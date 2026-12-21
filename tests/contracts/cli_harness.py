"""Deterministic native-tool fake and parsing helpers for CLI contract tests."""

from __future__ import annotations

import copy
import io
import json
import re
import tarfile
from pathlib import Path
from typing import Any

import pytest

from sandboxspec import cli
from sandboxspec.runner import CommandResult
from tests.fake_runner import FakeRunner, inspect_payload, result, settings_payload

GLOBAL_DENY_RULE: dict[str, Any] = {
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

_GUEST_PROBE_OUTPUT = "\n".join(
    [
        "USER=agent",
        "UID=1000",
        "HOME=/home/agent",
        "PWD=/home/agent/workspace",
        "ARCH=aarch64",
        "OS_ID=debian",
        "OS_VERSION=13",
        "OS_PRETTY=Debian GNU/Linux 13 (trixie)",
        "PYTHON=/usr/bin/python3",
        "GO=",
        "DOCKER=/usr/bin/docker",
        "VIM=/usr/bin/vim",
        "GIT=/usr/bin/git",
    ]
)


def plan_digest(output: str) -> str:
    """Extract the reviewed plan hash printed by a CLI plan/confirmation path."""
    match = re.search(r"^plan hash: ([0-9a-f]{64})$", output, re.MULTILINE)
    assert match is not None, output
    return match.group(1)


def printed_path(output: str, prefix: str) -> Path:
    """Extract a filesystem path printed after a stable output prefix."""
    match = re.search(rf"^{re.escape(prefix)}(.+)$", output, re.MULTILINE)
    assert match is not None, output
    return Path(match.group(1).strip())


def evidence_path(output: str) -> Path:
    """Extract an evidence path printed by a verification/apply CLI command."""
    return printed_path(output, "Evidence: ")


def _split_target(value: str) -> tuple[str, str | None]:
    normalized = value.strip().lower().rstrip(".")
    if normalized.startswith("["):
        end = normalized.find("]")
        if end < 0:
            return normalized, None
        host = normalized[1:end]
        rest = normalized[end + 1 :]
        return host, rest[1:] if rest.startswith(":") else None
    if ":" in normalized:
        host, port = normalized.rsplit(":", 1)
        return host, port
    return normalized, None


def _resource_covers(resource: str, target: str) -> bool:
    resource_host, resource_port = _split_target(resource)
    target_host, target_port = _split_target(target)
    if resource_port is not None and target_port is not None and resource_port != target_port:
        return False
    if resource_host in {"**", "*"}:
        return True
    if resource_host == target_host:
        return True
    if resource_host.startswith("*."):
        suffix = resource_host[1:]
        return target_host.endswith(suffix) and target_host != suffix[1:]
    if resource_host.startswith("**."):
        return target_host.endswith(resource_host[2:])
    return False


def _write_workspace_tar(path: Path) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    data = b"hello from the fake workspace\n"
    with tarfile.open(path, "w:gz") as archive:
        member = tarfile.TarInfo("workspace/a.txt")
        member.size = len(data)
        archive.addfile(member, io.BytesIO(data))


class FakeNative:
    """Stateful in-memory fake of the native ``sbx``/``ssh`` tools."""

    def __init__(
        self,
        *,
        host_policy: bool = False,
        settings: list[dict[str, Any]] | None = None,
        hidden_settings: tuple[str, ...] = ("feature.ssh",),
    ) -> None:
        self.settings = copy.deepcopy(settings if settings is not None else settings_payload())
        self.hidden_settings = set(hidden_settings)
        self.policy_rules: list[dict[str, Any]] = [copy.deepcopy(GLOBAL_DENY_RULE)] if host_policy else []
        self.sandboxes: dict[str, dict[str, Any]] = {}
        self.guest_files: dict[str, str] = {}
        self.ssh_stdout = "proxycommand /usr/bin/ssh -W %h:%p jump\nstricthostkeychecking yes\n"
        self.env_plan_code = 0
        self.env_plan_stderr = ""
        self.env_create_code = 0
        self.env_rm_code = 0
        self._rule_counter = 0
        self._runner: FakeRunner | None = None

    @property
    def runner(self) -> FakeRunner:
        assert self._runner is not None, "FakeNative.install() was not called"
        return self._runner

    @property
    def calls(self) -> list[list[str]]:
        return self.runner.calls

    def install(self, monkeypatch: pytest.MonkeyPatch) -> FakeRunner:
        runner = FakeRunner(self.handle)
        self._runner = runner
        monkeypatch.setattr(cli, "build_runner", lambda: runner)
        return runner

    def seed_sandbox(self, name: str, **overrides: Any) -> None:
        self.sandboxes[name] = inspect_payload(name, **overrides)

    def _setting_record(self, key: str) -> dict[str, Any] | None:
        for record in self.settings:
            if record.get("key") == key:
                return record
        return None

    def _set_setting(self, key: str, raw: str) -> bool:
        record = self._setting_record(key)
        if record is None:
            return False
        kind = record.get("type")
        value: Any
        if kind == "bool":
            value = raw == "true"
        elif kind == "int":
            value = int(raw)
        elif kind == "float":
            value = float(raw)
        elif kind == "string":
            value = raw
        else:
            value = json.loads(raw)
        record["value"] = value
        record["source"] = "override"
        return True

    def _unset_setting(self, key: str) -> None:
        record = self._setting_record(key)
        if record is not None and record.get("source") == "override":
            record["value"] = copy.deepcopy(record.get("default"))
            record["source"] = "default"

    @staticmethod
    def _option(argv: list[str], name: str) -> str | None:
        try:
            index = argv.index(name)
        except ValueError:
            return None
        if index + 1 >= len(argv):
            return None
        return argv[index + 1]

    def _add_policy_rule(self, argv: list[str]) -> None:
        decision = argv[2]
        sandbox = self._option(argv, "--sandbox") or ""
        destination = argv[-1]
        protocols: list[str] = []
        method: str | None = None
        path: str | None = None
        query: dict[str, str] = {}
        index = 4
        while index < len(argv) - 1:
            token, value = argv[index], argv[index + 1]
            if token == "--protocol":
                protocols.append(value)
            elif token == "--method":
                method = value
            elif token == "--path":
                path = value
            elif token == "--query":
                key, _, raw = value.partition("=")
                query[key] = raw
            index += 2
        self._rule_counter += 1
        rule_id = f"added-{self._rule_counter}"
        record: dict[str, Any] = {
            "id": rule_id,
            "name": rule_id,
            "policy_id": "local-policy",
            "scope": f"sandbox:{sandbox}",
            "applies_to": f"sandbox:{sandbox}",
            "resource_type": "network",
            "decision": decision,
            "resources": [destination],
            "protocols": protocols or ["tcp"],
            "origin": "local",
            "layer": "local",
            "status": "active",
            "editable": True,
            "sandbox_id": sandbox or None,
            "actions": [f"net:connect:{protocols[0] if protocols else 'tcp'}"],
        }
        if method is not None:
            record["method"] = method
        if path is not None:
            record["path"] = path
        if query:
            record["query"] = query
        self.policy_rules.append(record)

    @staticmethod
    def _rule_applies(rule: dict[str, Any], sandbox: str) -> bool:
        return (
            rule.get("applies_to") in {"all", "global"}
            or rule.get("scope") == "global"
            or rule.get("sandbox_id") == sandbox
            or rule.get("applies_to") == f"sandbox:{sandbox}"
        )

    def _policy_check(self, argv: list[str]) -> CommandResult:
        sandbox = self._option(argv, "--sandbox") or ""
        target = argv[-1]
        effective = [rule for rule in self.policy_rules if self._rule_applies(rule, sandbox)]
        for rule in effective:
            if rule.get("decision") == "deny" and any(
                _resource_covers(str(resource), target) for resource in rule.get("resources", [])
            ):
                payload = {
                    "allowed": False,
                    "target": target,
                    "context": f"sandbox:{sandbox}",
                    "rule": str(rule.get("name") or rule.get("id") or ""),
                    "reason": "Denied by test rule",
                }
                return result(argv, code=1, stdout=json.dumps(payload))
        for rule in effective:
            if rule.get("decision") == "allow" and any(
                _resource_covers(str(resource), target) for resource in rule.get("resources", [])
            ):
                payload = {
                    "allowed": True,
                    "target": target,
                    "context": f"sandbox:{sandbox}",
                    "rule": str(rule.get("name") or rule.get("id") or ""),
                    "reason": "",
                }
                return result(argv, stdout=json.dumps(payload))
        payload = {
            "allowed": False,
            "target": target,
            "context": f"sandbox:{sandbox}",
            "rule": "default-deny",
            "reason": "No matching allow rule (default deny)",
        }
        return result(argv, code=1, stdout=json.dumps(payload))

    def _guest_exec(self, argv: list[str]) -> CommandResult:
        try:
            marker = argv.index("--")
        except ValueError:
            return result(argv)
        command = argv[marker + 1 :]
        if len(command) >= 3 and command[:2] == ["/bin/sh", "-c"] and "id -un" in command[2]:
            return result(argv, stdout=_GUEST_PROBE_OUTPUT + "\n")
        if command[:1] == ["cat"]:
            path = command[1] if len(command) > 1 else ""
            if path in self.guest_files:
                return result(argv, stdout=self.guest_files[path])
            return result(argv, code=1, stderr=f"cat: {path}: No such file or directory")
        if command[:3] == ["opencode", "session", "list"]:
            return result(argv, stdout="[]")
        if command[:3] == ["opencode", "session", "export"]:
            return result(argv, stdout="{}")
        if command[:3] == ["opencode", "service", "status"]:
            return result(argv, stdout="running\n")
        if command[:1] == ["git"] and ("rev-parse" in command or "status" in command):
            return result(argv, code=1, stderr="not a git repository")
        return result(argv)

    def _copy(self, argv: list[str]) -> CommandResult:
        if len(argv) < 4:
            return result(argv, code=1, stderr="missing copy arguments")
        source, destination = argv[2], argv[3]
        source_is_guest = ":" in source
        destination_is_guest = ":" in destination
        if source_is_guest and not destination_is_guest:
            path = Path(destination)
            if path.name == "backup.tar.gz":
                _write_workspace_tar(path)
            return result(argv)
        if not source_is_guest and destination_is_guest:
            guest_path = destination.split(":", 1)[1]
            if guest_path == "/home/agent/.config/opencode/opencode.json":
                self.guest_files[guest_path] = Path(source).read_text(encoding="utf-8")
            return result(argv)
        return result(argv, code=1, stderr=f"unsupported copy: {source} -> {destination}")

    def handle(self, argv: list[str], _kwargs: dict[str, Any]) -> CommandResult:
        if argv == ["sbx", "settings", "ls", "--format", "json"]:
            visible = [
                copy.deepcopy(record) for record in self.settings if record.get("key") not in self.hidden_settings
            ]
            return result(argv, stdout=json.dumps(visible))
        if argv[:3] == ["sbx", "settings", "get"]:
            record = self._setting_record(argv[3])
            if record is None:
                return result(argv, code=1, stderr=f"unknown setting: {argv[3]}")
            return result(argv, stdout=json.dumps(record))
        if argv[:3] == ["sbx", "settings", "set"]:
            if not self._set_setting(argv[3], argv[4]):
                return result(argv, code=1, stderr=f"unknown setting: {argv[3]}")
            return result(argv)
        if argv[:3] == ["sbx", "settings", "unset"]:
            self._unset_setting(argv[3])
            return result(argv)
        if argv[:3] == ["sbx", "policy", "ls"]:
            return result(argv, stdout=json.dumps({"rules": self.policy_rules}))
        if argv[:4] in (["sbx", "policy", "allow", "network"], ["sbx", "policy", "deny", "network"]):
            self._add_policy_rule(argv)
            return result(argv)
        if argv[:4] == ["sbx", "policy", "rm", "network"]:
            rule_id = self._option(argv, "--id")
            self.policy_rules = [rule for rule in self.policy_rules if rule.get("id") != rule_id]
            return result(argv)
        if argv[:4] == ["sbx", "policy", "check", "network"]:
            return self._policy_check(argv)
        if argv[:3] == ["sbx", "env", "plan"] and "--help" not in argv:
            if self.env_plan_code:
                return result(argv, code=self.env_plan_code, stderr=self.env_plan_stderr)
            name = self._option(argv, "--name") or "sandbox"
            return result(argv, stdout=f"ENVIRONMENT\n  Name: {name}\n\nSANDBOX\n  + {name}\n")
        if argv[:3] == ["sbx", "env", "create"] and "--help" not in argv:
            if self.env_create_code:
                return result(argv, code=self.env_create_code, stderr="native create failed")
            name = self._option(argv, "--name") or ""
            if name and name not in self.sandboxes:
                self.seed_sandbox(name)
            return result(argv)
        if argv[:3] == ["sbx", "env", "rm"] and "--help" not in argv:
            if self.env_rm_code:
                return result(argv, code=self.env_rm_code, stderr="native remove failed")
            name = self._option(argv, "--name") or ""
            self.sandboxes.pop(name, None)
            return result(argv)
        if argv[:2] == ["sbx", "inspect"]:
            name = argv[2] if len(argv) > 2 else ""
            if name in self.sandboxes:
                return result(argv, stdout=json.dumps(self.sandboxes[name]))
            return result(argv, code=1, stderr=f"sandbox not found: {name}")
        if argv == ["sbx", "ls", "--format", "json"]:
            records = [
                {
                    "name": payload.get("name"),
                    "id": payload.get("id"),
                    "agent": payload.get("agent"),
                    "status": payload.get("state", "running"),
                    "ports": payload.get("ports", []),
                    "cpus": payload.get("cpus", 0),
                    "memory": payload.get("memory", ""),
                    "detached": payload.get("detached", False),
                }
                for payload in self.sandboxes.values()
            ]
            return result(argv, stdout=json.dumps(records))
        if argv[:2] == ["sbx", "cp"]:
            return self._copy(argv)
        if argv[:3] == ["sbx", "secret", "ls"]:
            return result(argv, stdout=json.dumps({"custom_secrets": []}))
        if argv[:2] == ["sbx", "stop"]:
            return result(argv)
        if argv[:2] == ["sbx", "exec"]:
            return self._guest_exec(argv)
        if argv[:2] == ["ssh", "-G"]:
            return result(argv, stdout=self.ssh_stdout)
        return result(argv)
