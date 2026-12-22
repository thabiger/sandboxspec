"""Native ``sbx policy`` listing, command execution and decision JSON parsing.

The adapter owns argv construction and JSON decoding only; network rule models,
planning and matching rules live in :mod:`sandboxspec.domain.network`.
"""

from __future__ import annotations

import json
from collections.abc import Mapping
from typing import cast

from sandboxspec.domain.errors import CapabilityError
from sandboxspec.domain.network import (
    NativeRule,
    PolicyCheck,
    PolicyOperation,
    RuleDecision,
)
from sandboxspec.domain.operations import CommandFailureMode, CommandOptions
from sandboxspec.domain.secrets import redact_text
from sandboxspec.services.ports import CommandRunner


def _parse_rules_payload(stdout: str) -> list[object]:
    try:
        payload: object = json.loads(stdout)
    except json.JSONDecodeError as exc:
        raise CapabilityError("could not parse `sbx policy ls --json`") from exc
    if not isinstance(payload, dict):
        raise CapabilityError("unexpected `sbx policy ls --json` shape")
    rules = cast("dict[str, object]", payload).get("rules")
    if not isinstance(rules, list):
        raise CapabilityError("unexpected `sbx policy ls --json` shape")
    return cast("list[object]", rules)


def _parse_resources(item: Mapping[str, object]) -> tuple[str, ...]:
    resources = item.get("resources")
    if not isinstance(resources, list) or not all(isinstance(value, str) for value in resources):
        raise CapabilityError("network rule has malformed resources")
    return tuple(cast("list[str]", resources))


def _parse_protocols(item: Mapping[str, object]) -> str:
    protocols = item.get("protocols")
    if isinstance(protocols, list) and protocols:
        return ",".join(str(value) for value in cast("list[object]", protocols))
    return "tcp"


def _parse_query(item: Mapping[str, object]) -> tuple[tuple[str, str], ...]:
    query_raw = item.get("query") or {}
    if not isinstance(query_raw, dict):
        return ()
    query = cast("dict[object, object]", query_raw)
    return tuple(sorted((str(key), str(value)) for key, value in query.items()))


def _parse_actions(item: Mapping[str, object]) -> tuple[str, ...]:
    actions = cast("list[object]", item.get("actions", []))
    return tuple(str(action) for action in actions if isinstance(action, str))


def _optional_string(item: Mapping[str, object], key: str) -> str | None:
    value = item.get(key)
    return value if isinstance(value, str) else None


def _parse_rule(item: dict[str, object]) -> NativeRule:
    return NativeRule(
        id=str(item.get("id", "")),
        name=str(item.get("name", "")),
        policy_id=str(item.get("policy_id", "")),
        scope=str(item.get("scope", "")),
        applies_to=str(item.get("applies_to", "")),
        decision=str(item.get("decision", "")),
        resources=_parse_resources(item),
        resource_type=str(item.get("resource_type", "")),
        origin=str(item.get("origin", "")),
        layer=str(item.get("layer", "")),
        status=str(item.get("status", "")),
        editable=bool(item.get("editable", False)),
        sandbox_id=_optional_string(item, "sandbox_id"),
        protocol=_parse_protocols(item),
        method=_optional_string(item, "method"),
        path=_optional_string(item, "path"),
        query=_parse_query(item),
        actions=_parse_actions(item),
    )


def _check_argv(sandbox: str, target: str, protocol: str) -> list[str]:
    argv = ["sbx", "policy", "check", "network", "--sandbox", sandbox, "--json"]
    if protocol and protocol != "tcp":
        argv.extend(["--protocol", protocol])
    argv.append(target)
    return argv


def _parse_check_payload(stdout: str, target: str) -> dict[str, object]:
    try:
        payload: object = json.loads(stdout)
    except json.JSONDecodeError as exc:
        raise CapabilityError(f"could not parse policy check for {target}") from exc
    if not isinstance(payload, dict) or "allowed" not in payload:
        raise CapabilityError(f"unexpected policy check response for {target}")
    return cast("dict[str, object]", payload)


def _build_policy_check(record: Mapping[str, object], target: str) -> PolicyCheck:
    allowed = bool(record.get("allowed"))
    return PolicyCheck(
        target=str(record.get("target", target)),
        decision=RuleDecision.ALLOW if allowed else RuleDecision.DENY,
        allowed=allowed,
        rule=str(record.get("rule", "")),
        context=str(record.get("context", "")),
        reason=str(record.get("reason", "")),
    )


class SbxPolicyGateway:
    """Native policy listing, command execution and decision gateway for one runner."""

    def __init__(self, runner: CommandRunner) -> None:
        """Bind the gateway to a trusted native command runner."""
        self._runner = runner

    def list_rules(self) -> list[NativeRule]:
        """Load native network rules from ``sbx policy ls --json``."""
        result = self._runner.run(["sbx", "policy", "ls", "--json"])
        rules: list[NativeRule] = []
        for item in _parse_rules_payload(result.stdout):
            if not isinstance(item, dict) or item.get("resource_type") != "network":
                continue
            rules.append(_parse_rule(cast("dict[str, object]", item)))
        return rules

    def execute(self, operation: PolicyOperation) -> None:
        """Execute one reviewed native policy add or revoke operation."""
        self._runner.run(list(operation.argv))

    def check(self, sandbox: str, target: str, *, protocol: str = "tcp") -> PolicyCheck:
        """Evaluate a network target with native policy check."""
        result = self._runner.run(
            _check_argv(sandbox, target, protocol),
            options=CommandOptions(failure_mode=CommandFailureMode.RETURN),
        )
        if not result.stdout.strip():
            raise CapabilityError(f"policy check failed for {target}: {redact_text(result.stderr)}")
        return _build_policy_check(_parse_check_payload(result.stdout, target), target)


__all__ = ["SbxPolicyGateway"]
