"""Tests for canonical credential patterns and redaction."""

from __future__ import annotations

import ast
import json
import re
import sys
from pathlib import Path

import pytest

from sandboxspec.adapters.native_runner import redact_text as runner_redact_text
from sandboxspec.domain import secrets, security
from sandboxspec.domain.errors import SecurityBlock
from tests.support import compose_opencode_config

_CATALOG = (
    ("sbx_cloud_secret", r"sbx-cs-[A-Za-z0-9_-]{8,}"),
    ("opencode_secret", r"oc_sk_[A-Za-z0-9._-]{8,}"),
    ("sk_token", r"sk-[A-Za-z0-9_-]{16,}"),
    ("github_token", r"gh[pousr]_[A-Za-z0-9]{20,}"),
    ("private_key", r"-----BEGIN [A-Z ]*PRIVATE KEY-----"),
    ("authorization_bearer", r"(?i)(authorization\s*:\s*bearer\s+)\S+"),
    ("x_api_key", r"(?i)(x-api-key\s*:\s*)\S+"),
    ("password", r"(?i)(password\s*[=:]\s*)\S+"),
)


def test_canonical_credential_pattern_catalog_is_exact() -> None:
    catalog = secrets.CREDENTIAL_PATTERNS
    assert isinstance(catalog, tuple)
    assert tuple((entry.name, entry.regex.pattern) for entry in catalog) == _CATALOG
    assert all(isinstance(entry.regex, re.Pattern) for entry in catalog)
    assert len({entry.name for entry in catalog}) == len(catalog)


@pytest.mark.parametrize(
    ("raw", "expected"),
    [
        ("sbx-cs-abcdefgh", "<redacted>"),
        ("oc_sk_abcdefgh", "<redacted>"),
        ("sk-abcdefghijklmnop", "<redacted>"),
        ("ghp_abcdefghijklmnopqrst", "<redacted>"),
        ("Authorization: Bearer abc.def", "Authorization: Bearer <redacted>"),
        ("x-api-key: topsecret", "x-api-key: <redacted>"),
        ("password=hunter2", "password=<redacted>"),
        ("password: hunter2", "password: <redacted>"),
    ],
)
def test_redaction_patterns_and_group_preservation(raw: str, expected: str) -> None:
    assert secrets.redact_text(raw) == expected


def test_redaction_omits_private_key_markers() -> None:
    marker = "-----BEGIN RSA PRIVATE KEY-----"
    assert secrets.redact_text(marker) == marker


def test_detection_sets_preserve_call_site_behavior() -> None:
    marker = "-----BEGIN RSA PRIVATE KEY-----"
    sample = "sk-abcdefghijklmnop"
    assert secrets.contains_secret_shape(marker)
    assert not secrets.contains_token_shape(marker)
    assert secrets.contains_secret_shape(sample)
    assert secrets.contains_token_shape(sample)
    assert not secrets.contains_secret_shape("Authorization: Bearer abc")
    assert secrets.redact_text("Authorization: Bearer abc") == "Authorization: Bearer <redacted>"


def test_private_key_is_detected_by_security_but_not_opencode(tmp_path: Path) -> None:
    marker = "-----BEGIN RSA PRIVATE KEY-----"
    with pytest.raises(SecurityBlock) as excinfo:
        security.assert_no_secret_text(marker, where="artifact.json")
    assert str(excinfo.value) == "credential-shaped value detected in artifact.json"

    root = tmp_path / "repo"
    target = root / "config" / "opencode" / "private-key.json"
    target.parent.mkdir(parents=True)
    target.write_text(json.dumps({"apiKey": marker}), encoding="utf-8")
    # OpenCode scanning checks token shapes only.
    composed = compose_opencode_config(
        root, ["config/opencode/private-key.json"], inference_mode="hosted"
    )
    assert composed == {"apiKey": marker}


def test_opencode_token_secret_message_is_unchanged(tmp_path: Path) -> None:
    root = tmp_path / "repo"
    target = root / "config" / "opencode" / "secret.json"
    target.parent.mkdir(parents=True)
    target.write_text(json.dumps({"apiKey": "sk-abcdefghijklmnop"}), encoding="utf-8")
    with pytest.raises(SecurityBlock) as excinfo:
        compose_opencode_config(root, ["config/opencode/secret.json"], inference_mode="hosted")
    assert str(excinfo.value) == (
        "credential-shaped value in native OpenCode config: config/opencode/secret.json"
    )


def test_runner_reexports_domain_redaction() -> None:
    assert runner_redact_text is secrets.redact_text


def _imported_module_names(path: Path) -> set[str]:
    tree = ast.parse(path.read_text(encoding="utf-8"))
    names: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            names.update(alias.name for alias in node.names)
        elif isinstance(node, ast.ImportFrom) and node.module is not None:
            names.add(node.module)
    return names


def test_domain_package_imports_only_domain_and_stdlib() -> None:
    domain_root = Path(__file__).resolve().parents[2] / "src" / "sandboxspec" / "domain"
    forbidden = {
        "sandboxspec.config",
        "sandboxspec.bootstrap",
        "sandboxspec.adapters",
        "sandboxspec.entrypoints",
        "sandboxspec.runner",
        "sandboxspec.guardrails",
        "yaml",
        "subprocess",
        "socket",
        "http",
        "urllib",
        "tarfile",
        "fcntl",
        "tempfile",
        "shutil",
        "os",
    }
    allowed = {("project.py", "urllib.parse")}
    for path in sorted(domain_root.rglob("*.py")):
        for module in _imported_module_names(path):
            if (path.name, module) in allowed:
                continue
            assert module not in forbidden, f"{path.name} imports {module}"
            assert module.split(".", 1)[0] not in {"urllib", "http"}, (
                f"{path.name} imports {module}"
            )
            if module.split(".", 1)[0] == "sandboxspec":
                assert module.startswith("sandboxspec.domain"), f"{path.name} imports {module}"
            else:
                assert module.split(".", 1)[0] in sys.stdlib_module_names, (
                    f"{path.name} imports {module}"
                )
