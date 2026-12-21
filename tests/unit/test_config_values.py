from __future__ import annotations

import ast
import hashlib
import inspect
import json
import sys
from pathlib import Path
from urllib.parse import urlparse

import pytest

from sandboxspec import config
from sandboxspec.adapters import config_files
from sandboxspec.domain import values as domain_values
from sandboxspec.domain.errors import ConfigError

_LOADER_MODULES = [
    pytest.param(config, id="config-wrapper"),
    pytest.param(config_files, id="config-files-adapter"),
]


def _write(path: Path, content: str) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(content, encoding="utf-8")
    return path


def test_config_reexports_adapter_identity_and_domain_constants() -> None:
    assert config.file_sha256 is config_files.file_sha256
    assert config.file_sha256_str is config_files.file_sha256_str
    assert config.resolve_repo_path is config_files.resolve_repo_path
    assert config.MAX_CONFIG_BYTES == domain_values.MAX_CONFIG_BYTES == 1_000_000
    assert config.MAX_DEPTH == domain_values.MAX_DEPTH == 32
    assert config.MAX_ITEMS == domain_values.MAX_ITEMS == 10_000
    assert config.MAX_NATIVE_VALUE_DEPTH == domain_values.MAX_NATIVE_VALUE_DEPTH == 10
    assert config.CONTROL_CHAR_LIMIT == domain_values.CONTROL_CHAR_LIMIT == 0x20
    assert config.HOST_PORT_RANGE_SIZE == domain_values.HOST_PORT_RANGE_SIZE == 2
    assert config.PROJECT_NAME_RE is domain_values.PROJECT_NAME_RE
    assert config.PROFILE_NAME_RE is domain_values.PROFILE_NAME_RE
    assert config.SETTING_KEY_RE is domain_values.SETTING_KEY_RE
    assert config.PACKAGE_RE is domain_values.PACKAGE_RE
    assert config.GUEST_PATH_RE is domain_values.GUEST_PATH_RE
    assert config.RESERVED_PROJECT_NAMES is domain_values.RESERVED_PROJECT_NAMES
    assert config.PROJECT_NAME_RE.pattern == r"^[a-z](?:[a-z0-9-]{0,46}[a-z0-9])?$"
    assert config.PROFILE_NAME_RE.pattern == r"^[a-z][a-z0-9-]{0,46}$"
    assert config.SETTING_KEY_RE.pattern == r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,200}$"
    assert config.PACKAGE_RE.pattern == r"^[a-z0-9][a-z0-9+.-]+$"
    assert config.GUEST_PATH_RE.pattern == r"^/"
    expected_reserved = {
        "default",
        "sbx",
        "sandbox",
        "opencode",
        "agent",
        "host",
        "cloud",
    }
    assert expected_reserved == config.RESERVED_PROJECT_NAMES


def test_wrapper_signatures_and_defaults_are_preserved() -> None:
    assert inspect.signature(config.load_yaml).parameters["max_bytes"].default == 1_000_000
    assert inspect.signature(config.load_json).parameters["max_bytes"].default == 1_000_000
    assert inspect.signature(config.load_yaml).return_annotation == "Any"
    assert inspect.signature(config.load_json).return_annotation == "Any"
    project = inspect.signature(config.validate_project_name)
    assert project.parameters["where"].default == "project.name"
    assert project.return_annotation == "str"
    assert inspect.signature(config.validate_native_value).parameters["depth"].default == 0
    endpoint = inspect.signature(config.normalize_inference_endpoint)
    assert endpoint.parameters["where"].default == "inference endpoint"
    assert endpoint.return_annotation == "tuple[str, str]"
    rule = inspect.signature(config.validate_rule)
    assert rule.parameters["decision"].kind == inspect.Parameter.KEYWORD_ONLY
    assert rule.parameters["allow_template"].default is False


def test_config_loaders_delegate_to_adapter(monkeypatch: pytest.MonkeyPatch) -> None:
    calls: list[tuple[str, object, int]] = []

    def fake_load_yaml(path: object, *, max_bytes: int) -> dict[str, object]:
        calls.append(("yaml", path, max_bytes))
        return {"loaded": True}

    def fake_load_json(path: object, *, max_bytes: int) -> object:
        calls.append(("json", path, max_bytes))
        return ["loaded"]

    monkeypatch.setattr(config_files, "load_yaml", fake_load_yaml)
    monkeypatch.setattr(config_files, "load_json", fake_load_json)
    assert config.load_yaml("config.yaml", max_bytes=17) == {"loaded": True}
    assert config.load_json(Path("config.json")) == ["loaded"]
    assert calls == [
        ("yaml", "config.yaml", 17),
        ("json", Path("config.json"), 1_000_000),
    ]


def test_config_value_wrappers_delegate_to_domain(monkeypatch: pytest.MonkeyPatch) -> None:
    calls: list[tuple[str, tuple[object, ...], dict[str, object]]] = []

    def spy(name: str):
        def fake(*args: object, **kwargs: object) -> str:
            calls.append((name, args, kwargs))
            return "sentinel"

        return fake

    monkeypatch.setattr(domain_values, "validate_project_name", spy("project"))
    monkeypatch.setattr(domain_values, "validate_guest_path", spy("guest"))
    monkeypatch.setattr(domain_values, "validate_host_port", spy("port"))
    monkeypatch.setattr(domain_values, "validate_setting_key", spy("key"))
    monkeypatch.setattr(domain_values, "validate_native_value", spy("native"))
    monkeypatch.setattr(domain_values, "validate_rule", spy("rule"))

    assert config.validate_project_name("demo", "project.name") == "sentinel"
    assert config.validate_guest_path("/home/agent/x", "where") == "sentinel"
    assert config.validate_host_port(443, "port") == "sentinel"
    assert config.validate_setting_key("feature.flag", "setting") == "sentinel"
    assert config.validate_rule({"destination": "pypi.org:443"}, "allow", decision="allow") == (
        "sentinel"
    )
    assert calls == [
        ("project", ("demo", "project.name"), {}),
        ("guest", ("/home/agent/x", "where"), {}),
        ("port", (443, "port"), {}),
        ("key", ("feature.flag", "setting"), {}),
        (
            "rule",
            ({"destination": "pypi.org:443"}, "allow"),
            {"decision": "allow", "allow_template": False},
        ),
    ]


def test_native_and_normalize_wrappers_delegate_to_domain(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    native_calls: list[tuple[object, str, int]] = []

    def fake_native(value: object, where: str, *, depth: int) -> None:
        native_calls.append((value, where, depth))

    normalize_calls: list[tuple[str, str, object]] = []

    def fake_normalize(
        value: str, where: str = "inference endpoint", *, parse_url: object
    ) -> tuple[str, str]:
        normalize_calls.append((value, where, parse_url))
        return value, "normalized:443"

    monkeypatch.setattr(domain_values, "validate_native_value", fake_native)
    monkeypatch.setattr(domain_values, "normalize_inference_endpoint", fake_normalize)
    config.validate_native_value({"a": [True]}, "value", depth=2)
    assert config.normalize_inference_endpoint("https://example.com/v1", "where") == (
        "https://example.com/v1",
        "normalized:443",
    )
    assert config.inference_endpoint_destination("https://example.com/v1") == "normalized:443"
    assert native_calls == [({"a": [True]}, "value", 2)]
    assert normalize_calls == [
        ("https://example.com/v1", "where", urlparse),
        ("https://example.com/v1", "inference endpoint", urlparse),
    ]


@pytest.mark.parametrize("module", _LOADER_MODULES)
def test_safe_loader_missing_oversize_and_utf8_errors(module: object, tmp_path: Path) -> None:
    missing = tmp_path / "missing.yaml"
    with pytest.raises(ConfigError) as excinfo:
        module.load_yaml(missing)
    assert str(excinfo.value) == f"configuration file not found: {missing}"

    oversized = _write(tmp_path / "large.yaml", "a: 1\n")
    with pytest.raises(ConfigError) as excinfo:
        module.load_yaml(oversized, max_bytes=2)
    assert str(excinfo.value) == f"configuration file is too large (5 bytes): {oversized}"

    invalid = tmp_path / "invalid.yaml"
    invalid.write_bytes(b"\xff")
    with pytest.raises(ConfigError) as excinfo:
        module.load_yaml(invalid)
    assert str(excinfo.value) == f"configuration file is not valid UTF-8: {invalid}"

    missing_json = tmp_path / "missing.json"
    with pytest.raises(ConfigError) as excinfo:
        module.load_json(missing_json)
    assert str(excinfo.value) == f"configuration file not found: {missing_json}"


@pytest.mark.parametrize("module", _LOADER_MODULES)
def test_safe_yaml_loader_rejections(module: object, tmp_path: Path) -> None:
    duplicate = _write(tmp_path / "duplicate.yaml", "a: 1\na: 2\n")
    with pytest.raises(ConfigError) as excinfo:
        module.load_yaml(duplicate)
    assert str(excinfo.value) == "duplicate YAML key: 'a'"

    merge = _write(tmp_path / "merge.yaml", "base: &b {a: 1}\nchild:\n  <<: *b\n  b: 2\n")
    with pytest.raises(ConfigError) as excinfo:
        module.load_yaml(merge)
    assert str(excinfo.value) == "YAML merge keys (<<) are not allowed"

    empty = _write(tmp_path / "empty.yaml", "")
    with pytest.raises(ConfigError) as excinfo:
        module.load_yaml(empty)
    assert str(excinfo.value) == f"expected exactly one YAML document in {empty}"

    multi = _write(tmp_path / "multi.yaml", "a: 1\n---\nb: 2\n")
    with pytest.raises(ConfigError) as excinfo:
        module.load_yaml(multi)
    assert str(excinfo.value) == f"expected exactly one YAML document in {multi}"

    scalar = _write(tmp_path / "scalar.yaml", "value\n")
    with pytest.raises(ConfigError) as excinfo:
        module.load_yaml(scalar)
    assert str(excinfo.value) == f"top-level YAML value must be a mapping: {scalar}"

    nonfinite = _write(tmp_path / "nonfinite.yaml", "a: .nan\n")
    with pytest.raises(ConfigError) as excinfo:
        module.load_yaml(nonfinite)
    assert str(excinfo.value) == f"non-finite number at {nonfinite}.a"


@pytest.mark.parametrize("module", _LOADER_MODULES)
def test_safe_yaml_loader_parse_and_type_errors(module: object, tmp_path: Path) -> None:
    unsupported = _write(tmp_path / "date.yaml", "a: 2020-01-01\n")
    with pytest.raises(ConfigError) as excinfo:
        module.load_yaml(unsupported)
    assert str(excinfo.value) == (f"unsupported configuration value type at {unsupported}.a: date")

    invalid = _write(tmp_path / "invalid.yaml", "a: [\n")
    with pytest.raises(ConfigError) as excinfo:
        module.load_yaml(invalid)
    assert str(excinfo.value).startswith(f"invalid YAML in {invalid}: ")
    assert excinfo.value.__cause__ is not None


@pytest.mark.parametrize("module", _LOADER_MODULES)
def test_safe_json_loader_rejections(module: object, tmp_path: Path) -> None:
    duplicate = _write(tmp_path / "duplicate.json", '{"a": 1, "a": 2}')
    with pytest.raises(ConfigError) as excinfo:
        module.load_json(duplicate)
    assert str(excinfo.value) == "duplicate JSON key: 'a'"

    nonfinite = _write(tmp_path / "nonfinite.json", '{"a": NaN}')
    with pytest.raises(ConfigError) as excinfo:
        module.load_json(nonfinite)
    assert str(excinfo.value) == "non-finite JSON value is not allowed: NaN"

    control = _write(tmp_path / "control.json", json.dumps({"a": "bad\x01"}))
    with pytest.raises(ConfigError) as excinfo:
        module.load_json(control)
    assert str(excinfo.value) == f"control character is not allowed at {control}.a"

    invalid = _write(tmp_path / "invalid.json", '{"a":')
    with pytest.raises(ConfigError) as excinfo:
        module.load_json(invalid)
    assert str(excinfo.value).startswith(f"invalid JSON in {invalid}: ")
    assert excinfo.value.__cause__ is not None

    loaded = _write(tmp_path / "list.json", "[1, true, null]")
    assert module.load_json(loaded) == [1, True, None]


@pytest.mark.parametrize("module", _LOADER_MODULES)
def test_loader_depth_and_item_limits(module: object, tmp_path: Path) -> None:
    deep_path = _write(tmp_path / "deep.json", "[" * 34 + "0" + "]" * 34)
    with pytest.raises(ConfigError) as excinfo:
        module.load_json(deep_path)
    assert str(excinfo.value).startswith(f"configuration nesting is too deep at {deep_path}")

    items_path = _write(tmp_path / "items.json", json.dumps([0] * 10_001))
    with pytest.raises(ConfigError) as excinfo:
        module.load_json(items_path)
    assert str(excinfo.value) == f"too many list entries at {items_path}"

    mapping_path = _write(
        tmp_path / "mapping.json",
        json.dumps({f"key{index}": 0 for index in range(10_001)}),
    )
    with pytest.raises(ConfigError) as excinfo:
        module.load_json(mapping_path)
    assert str(excinfo.value) == f"too many mapping entries at {mapping_path}"


@pytest.mark.parametrize("module", _LOADER_MODULES)
def test_resolve_repo_path_contract(module: object, tmp_path: Path) -> None:
    root = tmp_path / "repo"
    target = _write(root / "config" / "file.yaml", "a: 1\n")
    assert module.resolve_repo_path(root, "config/file.yaml") == target.resolve()
    assert (
        module.resolve_repo_path(root, "config/missing.yaml", must_exist=False)
        == (root / "config" / "missing.yaml").resolve()
    )

    with pytest.raises(ConfigError) as excinfo:
        module.resolve_repo_path(root, "")
    assert str(excinfo.value) == "configuration path must be a non-empty string"

    with pytest.raises(ConfigError) as excinfo:
        module.resolve_repo_path(root, "/etc/passwd")
    assert str(excinfo.value) == (
        "configuration path must be relative to the repository: /etc/passwd"
    )

    with pytest.raises(ConfigError) as excinfo:
        module.resolve_repo_path(root, "bad\x01.yaml")
    assert str(excinfo.value) == "control character is not allowed at path"

    with pytest.raises(ConfigError) as excinfo:
        module.resolve_repo_path(root, "../outside.yaml")
    assert str(excinfo.value) == "configuration path may not contain '..': ../outside.yaml"

    with pytest.raises(ConfigError) as excinfo:
        module.resolve_repo_path(root, "config/file.txt", allowed_suffixes=(".yaml",))
    assert str(excinfo.value) == "configuration path has an unsupported suffix: config/file.txt"

    with pytest.raises(ConfigError) as excinfo:
        module.resolve_repo_path(root, "config/missing.yaml")
    assert str(excinfo.value) == "configuration path does not exist: config/missing.yaml"

    outside = _write(tmp_path / "outside.yaml", "a: 1\n")
    (root / "link.yaml").symlink_to(outside)
    with pytest.raises(ConfigError) as excinfo:
        module.resolve_repo_path(root, "link.yaml", allowed_suffixes=(".yaml",))
    assert str(excinfo.value) == "configuration path escapes the reviewed root: link.yaml"


@pytest.mark.parametrize("module", _LOADER_MODULES)
def test_hashing_contract(module: object, tmp_path: Path) -> None:
    sample = tmp_path / "sample.bin"
    payload = b"hello\x00world"
    sample.write_bytes(payload)
    expected_file = hashlib.sha256(payload).hexdigest()
    assert module.file_sha256(sample) == expected_file
    assert module.file_sha256_str("hello") == hashlib.sha256(b"hello").hexdigest()
    assert module.file_sha256_str("") == (
        "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
    )


def test_domain_values_imports_only_domain_and_stdlib() -> None:
    path = Path(__file__).resolve().parents[2] / "src" / "sandboxspec" / "domain" / "values.py"
    tree = ast.parse(path.read_text(encoding="utf-8"))
    modules: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            modules.update(alias.name for alias in node.names)
        elif isinstance(node, ast.ImportFrom) and node.module is not None:
            modules.add(node.module)
    forbidden = {
        "sandboxspec.config",
        "sandboxspec.bootstrap",
        "sandboxspec.adapters",
        "sandboxspec.entrypoints",
        "sandboxspec.services",
        "sandboxspec.runner",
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
    assert modules
    for module in modules:
        assert module not in forbidden, f"domain values imports {module}"
        if module.split(".", 1)[0] == "sandboxspec":
            assert module.startswith("sandboxspec.domain"), f"domain values imports {module}"
        else:
            assert module.split(".", 1)[0] in sys.stdlib_module_names, (
                f"domain values imports {module}"
            )


def test_validate_setting_key_contract() -> None:
    assert config.validate_setting_key("feature.ssh") == "feature.ssh"
    assert config.validate_setting_key("A_b-1", "field") == "A_b-1"
    with pytest.raises(ConfigError) as excinfo:
        config.validate_setting_key("bad key")
    assert str(excinfo.value) == "setting is not a valid native setting name: 'bad key'"
    with pytest.raises(ConfigError) as excinfo:
        config.validate_setting_key(3)
    assert str(excinfo.value) == "setting must be a string"
    with pytest.raises(ConfigError) as excinfo:
        config.validate_setting_key("")
    assert str(excinfo.value) == "setting may not be empty"
    with pytest.raises(ConfigError) as excinfo:
        config.validate_setting_key("bad\x01")
    assert str(excinfo.value) == "control character is not allowed at setting"


@pytest.mark.parametrize(
    "value",
    [True, False, 0, 5, 1.5, "text", [], [1, "a"], {}, {"feature.flag": True}],
)
def test_validate_native_value_accepts_json_compatible_values(value: object) -> None:
    assert config.validate_native_value(value, "value") is None
    assert config.validate_native_value(5, "value", depth=10) is None


def test_validate_native_value_rejections_are_exact() -> None:
    with pytest.raises(ConfigError) as excinfo:
        config.validate_native_value([], "value", depth=11)
    assert str(excinfo.value) == "native setting value is nested too deeply at value"
    with pytest.raises(ConfigError) as excinfo:
        config.validate_native_value(None, "value")
    assert str(excinfo.value) == "null is not supported as a native setting value at value"
    with pytest.raises(ConfigError) as excinfo:
        config.validate_native_value(float("nan"), "value")
    assert str(excinfo.value) == "non-finite number at value"
    with pytest.raises(ConfigError) as excinfo:
        config.validate_native_value("\x01", "value")
    assert str(excinfo.value) == "control character is not allowed at value"
    with pytest.raises(ConfigError) as excinfo:
        config.validate_native_value([None], "value")
    assert str(excinfo.value) == "null is not supported as a native setting value at value[0]"
    with pytest.raises(ConfigError) as excinfo:
        config.validate_native_value({1: "x"}, "value")
    assert str(excinfo.value) == "native mapping key must be a string at value"
    with pytest.raises(ConfigError) as excinfo:
        config.validate_native_value({"bad key": 1}, "value")
    assert str(excinfo.value) == ("value key is not a valid native setting name: 'bad key'")
    with pytest.raises(ConfigError) as excinfo:
        config.validate_native_value({"feature": None}, "value")
    assert str(excinfo.value) == (
        "null is not supported as a native setting value at value.feature"
    )
    with pytest.raises(ConfigError) as excinfo:
        config.validate_native_value(object(), "value")
    assert str(excinfo.value) == "unsupported native value at value: object"


def test_validate_project_name_contract() -> None:
    assert config.validate_project_name("demo-api") == "demo-api"
    assert config.validate_project_name("a") == "a"
    with pytest.raises(ConfigError) as excinfo:
        config.validate_project_name("Bad_Name")
    assert str(excinfo.value) == (
        "project.name does not match ^[a-z][a-z0-9-]{0,46}[a-z0-9]$: 'Bad_Name'"
    )
    with pytest.raises(ConfigError) as excinfo:
        config.validate_project_name("default")
    assert str(excinfo.value) == "project.name uses a reserved name: default"
    with pytest.raises(ConfigError) as excinfo:
        config.validate_project_name(3)
    assert str(excinfo.value) == "project.name must be a string"
    with pytest.raises(ConfigError) as excinfo:
        config.validate_project_name("")
    assert str(excinfo.value) == "project.name may not be empty"


def test_validate_guest_path_and_host_port_contract() -> None:
    assert config.validate_guest_path("/home/agent/workspace", "workspace") == (
        "/home/agent/workspace"
    )
    for invalid in ("/", "relative", "/home/../escape"):
        with pytest.raises(ConfigError) as excinfo:
            config.validate_guest_path(invalid, "workspace")
        assert str(excinfo.value) == (f"workspace must be a safe absolute guest path: {invalid!r}")
    with pytest.raises(ConfigError) as excinfo:
        config.validate_guest_path(3, "workspace")
    assert str(excinfo.value) == "workspace must be a string"

    assert config.validate_host_port(1, "port") == 1
    assert config.validate_host_port(65535, "port") == 65535
    for invalid in (0, 65536):
        with pytest.raises(ConfigError) as excinfo:
            config.validate_host_port(invalid, "port")
        assert str(excinfo.value) == "port must be between 1 and 65535"
    for invalid in (True, "80"):
        with pytest.raises(ConfigError) as excinfo:
            config.validate_host_port(invalid, "port")
        assert str(excinfo.value) == "port must be an integer"


@pytest.mark.parametrize(
    ("endpoint", "expected_destination"),
    [
        ("http://example.com/v1", "example.com:80"),
        ("https://example.com/v1", "example.com:443"),
        ("https://example.com:8443/v1", "example.com:8443"),
        ("HTTPS://Example.COM/v1", "example.com:443"),
        ("http://[::1]:11434/v1", "[::1]:11434"),
        ("https://[2001:db8::1]/v1", "[2001:db8::1]:443"),
    ],
)
def test_normalize_inference_endpoint_valid_forms(endpoint: str, expected_destination: str) -> None:
    assert config.normalize_inference_endpoint(endpoint) == (endpoint, expected_destination)
    assert config.inference_endpoint_destination(endpoint) == expected_destination


@pytest.mark.parametrize(
    ("endpoint", "message"),
    [
        (
            "http://user:pass@example.com:11434/v1",
            "inference endpoint must not embed credentials",
        ),
        (
            "http://user@example.com:11434/v1",
            "inference endpoint must not embed credentials",
        ),
        ("example.com:11434", "inference endpoint must be an absolute http(s) URL"),
        ("ftp://example.com/v1", "inference endpoint must be an absolute http(s) URL"),
        ("http:///v1", "inference endpoint must be an absolute http(s) URL"),
        ("", "inference endpoint may not be empty"),
        ("bad\x01", "control character is not allowed at inference endpoint"),
        ("ftp://example.com", "inference endpoint must be an absolute http(s) URL"),
    ],
)
def test_normalize_inference_endpoint_rejections(endpoint: str, message: str) -> None:
    with pytest.raises(ConfigError) as excinfo:
        config.normalize_inference_endpoint(endpoint)
    assert str(excinfo.value) == message
    with pytest.raises(ConfigError) as excinfo:
        config.inference_endpoint_destination(endpoint)
    assert str(excinfo.value) == message


def test_normalize_inference_endpoint_invalid_url_and_port_messages() -> None:
    with pytest.raises(ConfigError) as excinfo:
        config.normalize_inference_endpoint("http://[::1")
    assert str(excinfo.value) == "inference endpoint is not a valid URL: Invalid IPv6 URL"
    assert isinstance(excinfo.value.__cause__, ValueError)

    with pytest.raises(ConfigError) as excinfo:
        config.normalize_inference_endpoint("http://example.com:notaport/v1", "endpoint")
    assert str(excinfo.value).startswith("endpoint has an invalid port: ")
    assert isinstance(excinfo.value.__cause__, ValueError)

    with pytest.raises(ConfigError) as excinfo:
        config.normalize_inference_endpoint("http://example.com:99999/v1", "endpoint")
    assert str(excinfo.value).startswith("endpoint has an invalid port: ")

    with pytest.raises(ConfigError) as excinfo:
        config.normalize_inference_endpoint(3, "endpoint")
    assert str(excinfo.value) == "endpoint must be a string"


def test_validate_rule_normalizes_all_supported_fields() -> None:
    entry = {
        "destination": "Example.COM:443",
        "reason": "api access",
        "protocol": "tcp4",
        "method": "post",
        "path": "/v1/items",
        "query": {"page": "1", "limit": "10"},
    }
    result = config.validate_rule(entry, "allow", decision="allow", allow_template=True)
    assert result == {
        "destination": "Example.COM:443",
        "reason": "api access",
        "protocol": "tcp4",
        "method": "POST",
        "path": "/v1/items",
        "query": {"page": "1", "limit": "10"},
    }
    assert list(result) == ["destination", "reason", "protocol", "method", "path", "query"]
    assert config.validate_rule(
        {"destination": "pypi.org:443", "method": "any"}, "allow", decision="allow"
    ) == {"destination": "pypi.org:443", "method": "ANY"}
    assert config.validate_rule({"destination": "*.example.com:443"}, "deny", decision="deny") == {
        "destination": "*.example.com:443"
    }
    assert config.validate_rule({"destination": "example.com"}, "deny", decision="deny") == {
        "destination": "example.com"
    }


@pytest.mark.parametrize(
    ("entry", "message"),
    [
        ({}, "allow.destination is required"),
        ([], "allow must be a mapping"),
        (
            {"destination": "pypi.org:443", "zeta": 1, "alpha": 2},
            "unsupported keys in allow: alpha, zeta",
        ),
        (
            {"destination": "bad host:443"},
            "allow.destination may not contain whitespace",
        ),
        (
            {"destination": "https://example.com:443"},
            "allow.destination must be a host[:port], not a URL or credential",
        ),
        (
            {"destination": "user@example.com:443"},
            "allow.destination must be a host[:port], not a URL or credential",
        ),
        (
            {"destination": "example.com/path:443"},
            "allow.destination must be an exact host or IP with an explicit port",
        ),
        (
            {"destination": "[::1]/64"},
            "allow.destination CIDR rules are not allowed for managed allow rules",
        ),
        (
            {"destination": "*.example.com:443"},
            "allow.destination broad wildcard allow rules are forbidden",
        ),
        (
            {"destination": "[::1"},
            "allow.destination has an invalid IPv6 destination",
        ),
        ({"destination": "example.com:http"}, "allow.destination has an invalid port"),
        ({"destination": ":443"}, "allow.destination has an empty host"),
        (
            {"destination": "example.com:70000"},
            "allow.destination port must be between 1 and 65535",
        ),
        (
            {"destination": "example.com"},
            "allow.destination must include an explicit port",
        ),
        (
            {"destination": "pypi.org:443", "protocol": "sctp"},
            "allow.protocol must be one of: tcp, tcp4, tcp6, udp, udp4, udp6",
        ),
        (
            {"destination": "pypi.org:443", "method": "GET POST"},
            "allow.method is not a valid HTTP method",
        ),
        (
            {"destination": "pypi.org:443", "path": "v1"},
            "allow.path must start with /",
        ),
        (
            {"destination": "pypi.org:443", "query": []},
            "allow.query must be a mapping",
        ),
        (
            {"destination": "pypi.org:443", "query": {"page": 1}},
            "allow.query value must be a string",
        ),
        (
            {"destination": "pypi.org:443", "query": {1: "1"}},
            "allow.query key must be a string",
        ),
        (
            {"destination": "pypi.org:443", "reason": ""},
            "allow.reason may not be empty",
        ),
    ],
)
def test_validate_rule_rejections_are_exact(entry: object, message: str) -> None:
    with pytest.raises(ConfigError) as excinfo:
        config.validate_rule(entry, "allow", decision="allow", allow_template=True)
    assert str(excinfo.value) == message


def test_validate_rule_template_rules_are_exact() -> None:
    assert config.validate_rule(
        {"destination": "${HOST}:443"}, "allow", decision="allow", allow_template=True
    ) == {"destination": "${HOST}:443"}
    assert config.validate_rule(
        {"destination": "*:${PORT}"}, "deny", decision="deny", allow_template=True
    ) == {"destination": "*:${PORT}"}
    with pytest.raises(ConfigError) as excinfo:
        config.validate_rule(
            {"destination": "${HOST}:443/path"},
            "allow",
            decision="allow",
            allow_template=True,
        )
    assert str(excinfo.value) == (
        "allow.destination may not contain a path or CIDR when using variables"
    )
    with pytest.raises(ConfigError) as excinfo:
        config.validate_rule(
            {"destination": "${HOST"}, "allow", decision="allow", allow_template=True
        )
    assert str(excinfo.value) == ("allow.destination has an unterminated variable placeholder")
    with pytest.raises(ConfigError) as excinfo:
        config.validate_rule(
            {"destination": "*:${PORT}"}, "allow", decision="allow", allow_template=True
        )
    assert str(excinfo.value) == "allow.destination broad wildcard allow rules are forbidden"
