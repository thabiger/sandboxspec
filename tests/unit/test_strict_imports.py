"""Regression tests for strict import contracts and pure domain URL parsing."""

from __future__ import annotations

import ast
import sys
import tomllib
from pathlib import Path
from urllib.parse import urlparse as stdlib_urlparse

import pytest

from sandboxspec.domain.errors import ConfigError
from sandboxspec.domain.project import (
    LocalInferenceSpec,
    WorkspaceGitSpec,
    normalize_inference_endpoint,
)
from sandboxspec.domain.urls import ParsedUrl, parse_url, urlparse

_ROOT = Path(__file__).resolve().parents[2]
_SRC = _ROOT / "src" / "sandboxspec"
_FORBIDDEN_EXTERNAL_ROOTS = {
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
_OUTER_LAYER_MODULES = {
    "sandboxspec.config",
    "sandboxspec.bootstrap",
    "sandboxspec.adapters",
    "sandboxspec.entrypoints",
}

_URL_PARITY_CASES = [
    "http://127.0.0.1:11434/v1",
    "https://example.com/v1",
    "HTTP://Example.COM:443/v1",
    "http://example.com:080/v1",
    "http://[::1]:11434/v1",
    "https://[fe80::1%25eth0]:8443/repo.git",
    "http://user:pass@example.com/v1",
    "http://user@example.com/v1",
    "http://user:@example.com/v1",
    " http://example.com/v1",
    "http://example.com/v1 ",
    "\thttp://example.com:\t80/v1",
    "ftp://example.com/v1",
    "example.com/v1",
    "https://example.com/repo.git",
    "http://example.com",
    "http://example.com:",
    "http://[v1.fe80::1]/v1",
    "http://[v.fake]/v1",
    "http://[::1]junk:80/v1",
    "http://[127.0.0.1]/v1",
    "http://[not-ip]/v1",
    "http://example.com]/v1",
    "http://example.com]:80/v1",
    "http://::1/v1",
    "http://[::1/v1",
    "http://example.com:notaport/v1",
    "http://example.com:+80/v1",
    "http://example.com:65536/v1",
    "http://example.com:-1/v1",
    "http://example.com: 80/v1",
    "http://example.com:\uff18\uff10/v1",
    "http://example.com:\u0668\u0660/v1",
    "http://exa\u2100mple.com/v1",
    "http://\u4f8b\u3048.\u30c6\u30b9\u30c8/v1",
]


def _parser_outcome(parse, url: str) -> tuple[object, ...]:
    try:
        parsed = parse(url)
    except ValueError as exc:
        return ("parse_error", str(exc))
    try:
        port = parsed.port
    except ValueError as exc:
        return ("port_error", str(exc))
    return (
        "ok",
        parsed.scheme,
        parsed.hostname,
        parsed.username,
        parsed.password,
        port,
    )


@pytest.mark.parametrize("url", _URL_PARITY_CASES)
def test_domain_url_parser_matches_stdlib_urlparse(url: str) -> None:
    expected = _parser_outcome(stdlib_urlparse, url)
    assert _parser_outcome(parse_url, url) == expected
    assert _parser_outcome(urlparse, url) == expected


def test_parse_url_normalizes_fields_and_is_immutable() -> None:
    parsed = parse_url("HTTP://User:Secret@Example.COM:080/v1")
    assert isinstance(parsed, ParsedUrl)
    assert parsed.scheme == "http"
    assert parsed.netloc == "User:Secret@Example.COM:080"
    assert parsed.hostname == "example.com"
    assert parsed.username == "User"
    credential = parsed.password
    assert credential == "Secret"
    assert parsed.port == 80
    with pytest.raises(AttributeError):
        parsed.scheme = "https"


def test_parse_url_preserves_ipv6_zone_suffix_case() -> None:
    parsed = parse_url("http://[fe80::1%Eth0]:11434/v1")
    assert parsed.hostname == "fe80::1%Eth0"
    assert parsed.port == 11434


def test_project_models_use_domain_url_parser() -> None:
    spec = LocalInferenceSpec(endpoint="HTTP://Example.COM:080/v1")
    assert spec.endpoint == "HTTP://Example.COM:080/v1"
    assert normalize_inference_endpoint("HTTP://Example.COM:080/v1") == (
        "HTTP://Example.COM:080/v1",
        "example.com:80",
    )
    remote = WorkspaceGitSpec(mode="clone", remote="https://Example.com/repo.git")
    assert remote.remote == "https://Example.com/repo.git"
    with pytest.raises(ConfigError, match="must not embed credentials"):
        WorkspaceGitSpec(remote="https://user:pass@example.com/repo.git")
    with pytest.raises(ValueError, match=r"'not-ip' does not appear to be an IPv4 or IPv6"):
        WorkspaceGitSpec(remote="https://[not-ip]/repo.git")
    with pytest.raises(ConfigError) as excinfo:
        LocalInferenceSpec(endpoint="http://[not-ip]/v1")
    assert str(excinfo.value) == (
        "project.inference.local.endpoint is not a valid URL: "
        "'not-ip' does not appear to be an IPv4 or IPv6 address"
    )


def _imported_modules(path: Path) -> set[str]:
    tree = ast.parse(path.read_text(encoding="utf-8"))
    modules: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            modules.update(alias.name for alias in node.names)
        elif isinstance(node, ast.ImportFrom) and node.module is not None:
            modules.add(node.module)
            if node.module == "sandboxspec" or node.module.startswith("sandboxspec."):
                modules.update(
                    f"{node.module}.{alias.name}" for alias in node.names if alias.name != "*"
                )
    return modules


@pytest.mark.parametrize("layer", ["domain", "services"])
def test_domain_and_services_import_only_allowed_layers_and_stdlib(layer: str) -> None:
    allowed_sandbox_prefixes: tuple[str, ...] = (
        ("sandboxspec.domain",)
        if layer == "domain"
        else ("sandboxspec.domain", "sandboxspec.services")
    )
    layer_root = _SRC / layer
    paths = sorted(layer_root.rglob("*.py"))
    assert paths
    for path in paths:
        for module in _imported_modules(path):
            root = module.split(".", 1)[0]
            assert root not in _FORBIDDEN_EXTERNAL_ROOTS, f"{path} imports {module}"
            if root == "sandboxspec":
                assert module.startswith(allowed_sandbox_prefixes), f"{path} imports {module}"
                assert all(
                    module != outer and not module.startswith(f"{outer}.")
                    for outer in _OUTER_LAYER_MODULES
                ), f"{path} imports {module}"
            else:
                assert root in sys.stdlib_module_names, f"{path} imports {module}"
    if layer == "domain":
        assert "sandboxspec.domain.urls" in _imported_modules(layer_root / "project.py")
        assert not any(
            module == "urllib" or module.startswith("urllib.")
            for module in _imported_modules(layer_root / "project.py")
        )


def test_import_linter_contracts_have_no_ignore_imports() -> None:
    config = tomllib.loads((_ROOT / "pyproject.toml").read_text(encoding="utf-8"))
    contracts = config["tool"]["importlinter"]["contracts"]
    assert len(contracts) == 4
    for contract in contracts:
        assert "ignore_imports" not in contract
        assert contract.get("ignore_imports", []) == []
    domain_contract = next(
        contract
        for contract in contracts
        if contract["type"] == "forbidden"
        and "sandboxspec.domain" in contract["source_modules"]
        and "sandboxspec.services" in contract["source_modules"]
    )
    assert "ignore_imports" not in domain_contract
    assert domain_contract.get("ignore_imports", []) == []
    assert "urllib" in domain_contract["forbidden_modules"]
