from __future__ import annotations

import json
from dataclasses import replace
from pathlib import Path

import pytest

from sandboxspec.adapters.sbx_settings import SbxSettingsGateway
from sandboxspec.domain import security, settings, variables
from sandboxspec.domain.errors import SecurityBlock
from sandboxspec.domain.network import NetworkRule
from tests.fake_runner import FakeRunner, settings_payload
from tests.support import compose_profiles, repository


def _metadata():
    return SbxSettingsGateway(
        FakeRunner(
            lambda argv, _kwargs: __import__("tests.fake_runner", fromlist=["result"]).result(
                argv, stdout=json.dumps(settings_payload())
            )
        )
    ).load_metadata()


def test_mandatory_settings_pass() -> None:
    metadata = _metadata()
    assert security.check_mandatory_settings(metadata) == []


def test_mandatory_settings_fail_fuse_and_feature_ssh_shape() -> None:
    metadata = _metadata()
    metadata["sandbox.fuse"] = settings.SettingMeta(
        key="sandbox.fuse", type="bool", value=True, default=True, source="default"
    )
    metadata["feature.ssh"] = settings.SettingMeta(
        key="feature.ssh", type="bool", value=True, default=False, source="override"
    )
    issues = security.check_mandatory_settings(metadata)
    assert any("sandbox.fuse" in issue.message for issue in issues)
    assert any("feature.ssh" in issue.message for issue in issues)


def test_platform_contradiction_rejected(repo_root: Path) -> None:
    platform = repository(repo_root).platform()
    sandbox = dict(platform.security.assertions.sandbox)
    sandbox["local_only"] = False
    broken = replace(
        platform,
        security=replace(
            platform.security,
            assertions=replace(platform.security.assertions, sandbox=sandbox),
        ),
    )
    issues = security.check_platform_assertions(broken, _metadata())
    assert any(issue.code == "S01" for issue in issues)


def test_local_only_denies_required(repo_root: Path) -> None:
    project = repository(repo_root).project("demo-api")
    local = project.inference.local
    assert local is not None
    endpoint = local.endpoint
    local_vars = {
        variables.LOCAL_ENDPOINT_VAR: endpoint,
        variables.LOCAL_DESTINATION_VAR: "127.0.0.1:11434",
    }
    composed = compose_profiles(
        repo_root,
        [
            "base",
            "os-packages",
            "python",
            "containers",
            "vscode",
            "opencode",
            "local-llm",
            "local-only",
        ],
        [],
        [],
        variables=local_vars,
    )
    assert security.check_local_only(project, composed) == []
    without_denies = compose_profiles(
        repo_root,
        ["base", "opencode", "local-llm"],
        [],
        [],
        variables=local_vars,
    )
    issues = security.check_local_only(project, without_denies)
    assert any("opencode.ai:443" in issue.message for issue in issues)

    hosted_endpoint = replace(
        project,
        inference=replace(
            project.inference,
            local=replace(local, endpoint="https://api.openai.com/v1"),
        ),
    )
    hosted_issues = security.check_local_only(hosted_endpoint, composed)
    assert any(
        "local endpoint targets hosted inference host api.openai.com" in issue.message
        for issue in hosted_issues
    )


def test_deny_wildcard_coverage() -> None:
    denies = [NetworkRule("*.example.com:443", "deny")]
    assert security._deny_covers(denies, "api.example.com:443")
    assert not security._deny_covers(denies, "example.com:443")
    assert security._deny_covers([NetworkRule("**.example.com:443", "deny")], "a.b.example.com:443")


def test_secret_shape_detection() -> None:
    security.assert_no_secret_text("no secret here", where="test")
    with pytest.raises(SecurityBlock):
        security.assert_no_secret_text("token sk-abcdefghijklmnopqrstuvwxyz", where="test")
