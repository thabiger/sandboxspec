from __future__ import annotations

from collections.abc import Callable, Sequence
from typing import Any

from sandboxspec.adapters.native_runner import CommandResult


class FakeRunner:
    """Small deterministic native-tool fake for unit tests."""

    def __init__(
        self, handler: Callable[[list[str], dict[str, Any]], CommandResult | None] | None = None
    ):
        self.handler = handler or (lambda _argv, _kwargs: None)
        self.calls: list[list[str]] = []

    def run(self, argv: Sequence[str], **kwargs: Any) -> CommandResult:
        command = list(argv)
        self.calls.append(command)
        result = self.handler(command, kwargs)
        if result is not None:
            return result
        return CommandResult(tuple(command), 0, "", "", 0.0)

    def run_interactive(self, argv: Sequence[str], **kwargs: Any) -> int:
        self.calls.append(list(argv))
        result = self.handler(list(argv), kwargs)
        return result.returncode if result is not None else 0


def result(argv: Sequence[str], code: int = 0, stdout: str = "", stderr: str = "") -> CommandResult:
    return CommandResult(tuple(argv), code, stdout, stderr, 0.0)


def setting(  # noqa: PLR0913  mirrors native setting metadata fields
    key: str,
    native_type: str,
    value: Any,
    *,
    default: Any = None,
    source: str = "default",
    requires_restart: bool = False,
    env_var: str | None = None,
) -> dict[str, Any]:
    record = {
        "key": key,
        "type": native_type,
        "value": value,
        "default": default,
        "source": source,
        "description": f"test setting {key}",
        "requires_restart": requires_restart,
    }
    if env_var:
        record["env_var"] = env_var
    return record


def settings_payload() -> list[dict[str, Any]]:
    return [
        setting(
            "feature.ssh",
            "json",
            {"enabled": True, "variant": "", "variantPayload": ""},
            default={"enabled": False, "variant": "", "variantPayload": ""},
            source="override",
            requires_restart=True,
        ),
        setting(
            "ssh.agentForwardingEnabled",
            "bool",
            value=False,
            default=True,
            source="override",
            requires_restart=True,
        ),
        setting("ssh.autoCreate", "bool", value=False, default=False),
        setting("browser.enabled", "bool", value=False, default=True, source="override"),
        setting("clipboard.imagePaste", "bool", value=False, default=False),
        setting("skills.defaultMode", "string", "off", default="readonly", source="override"),
        setting("sandbox.fuse", "bool", value=False, default=True, source="override"),
        setting("mounts.allowSensitiveState", "bool", value=False, default=False),
        setting("model.server.enabled", "bool", value=True, default=True),
        setting("env.rememberHostCommands", "bool", value=False, default=False),
        setting("kit.allowedSources", "json", ["docker.io/"], default=["docker.io/"]),
        setting("new.setting", "int", 1, default=0),
    ]


def inspect_payload(name: str = "demo-api", **overrides: Any) -> dict[str, Any]:
    payload: dict[str, Any] = {
        "name": name,
        "id": "sandbox-id-123",
        "agent": "opencode",
        "state": "running",
        "detached": True,
        "cpus": 4,
        "memory": "8g",
        "workspace": None,
        "host_mounts": [],
        "runtime_mounts": [],
        "effective_working_dir": "/home/agent/workspace",
        "ports": ["127.0.0.1:8080->8080/tcp4"],
        "secrets": [{"name": "OPENCODE_API_KEY", "source": "custom"}],
        "mcp_servers": [],
        "network_policy": {"scope": "sandbox"},
    }
    payload.update(overrides)
    return payload


def sandbox_list(name: str = "demo-api") -> list[dict[str, Any]]:
    return [
        {
            "name": name,
            "id": "sandbox-id-123",
            "agent": "opencode",
            "status": "running",
            "ports": [],
            "cpus": 4,
            "memory": "8g",
            "detached": True,
        }
    ]


def policy_payload(rules: list[dict[str, Any]] | None = None) -> dict[str, Any]:
    return {"rules": rules or []}


def native_rule(  # noqa: PLR0913  mirrors native policy rule fields
    rule_id: str,
    decision: str,
    resource: str,
    *,
    scope: str = "sandbox:demo-api",
    applies_to: str = "sandbox:demo-api",
    origin: str = "local",
    editable: bool = True,
    sandbox_id: str | None = "demo-api",
) -> dict[str, Any]:
    return {
        "id": rule_id,
        "name": rule_id,
        "policy_id": "local-policy",
        "scope": scope,
        "applies_to": applies_to,
        "resource_type": "network",
        "decision": decision,
        "resources": [resource],
        "protocols": ["tcp"],
        "origin": origin,
        "layer": "local",
        "status": "active",
        "editable": editable,
        "sandbox_id": sandbox_id,
        "actions": ["net:connect:tcp"],
    }
