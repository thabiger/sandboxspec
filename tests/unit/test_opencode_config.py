"""Focused tests for OpenCode rules, file store adapter and compatibility shim."""

from __future__ import annotations

import ast
import hashlib
import inspect
import json
import sys
from pathlib import Path

import pytest

from sandboxspec.adapters.opencode_store import OpenCodeStore, write_composed_config
from sandboxspec.adapters.sbx_guest import SbxGuestGateway
from sandboxspec.domain import opencode as opencode_domain
from sandboxspec.domain import variables
from sandboxspec.domain.errors import CapabilityError, ConfigError, SecurityBlock
from sandboxspec.domain.opencode import (
    find_local_provider_base_urls,
    managed_config_matches,
    merge_json,
    prepare_composed_config,
    resolve_settings_strings,
    scan_for_secrets,
    validate_config_document,
    validate_config_reference,
)
from sandboxspec.services import ports
from sandboxspec.services.ports import OpenCodeCompositionRequest
from tests.fake_runner import FakeRunner, result
from tests.support import repository

_ROOT = Path(__file__).resolve().parents[2] / "src" / "sandboxspec"
_SAMPLE_VALUE = "sk-abcdefghijklmnopqrstuvwx"
_PRIVATE_KEY = "-----BEGIN RSA PRIVATE KEY-----"
_ENDPOINT = "http://127.0.0.1:11434/v1"


def _imports(path: Path) -> set[str]:
    tree = ast.parse(path.read_text(encoding="utf-8"))
    modules: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            modules.update(alias.name for alias in node.names)
        elif isinstance(node, ast.ImportFrom) and node.module:
            modules.add(node.module)
            if node.module == "sandboxspec":
                modules.update(f"sandboxspec.{alias.name}" for alias in node.names)
    return modules


class _FakeResolver:
    def __init__(self, paths: dict[str, Path]) -> None:
        self.paths = paths
        self.calls: list[tuple[str, dict[str, object]]] = []

    def resolve_reference(self, reference: str, **kwargs: object) -> Path:
        self.calls.append((reference, kwargs))
        return self.paths[reference]


def _store_with(tmp_path: Path, files: dict[str, str]) -> tuple[OpenCodeStore, _FakeResolver]:
    paths: dict[str, Path] = {}
    for reference, content in files.items():
        path = tmp_path / reference
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(content, encoding="utf-8")
        paths[reference] = path
    resolver = _FakeResolver(paths)
    return OpenCodeStore(resolver), resolver


def test_domain_opencode_is_pure() -> None:
    imports = _imports(_ROOT / "domain/opencode.py")
    sandbox_imports = {name for name in imports if name.startswith("sandboxspec.")}
    assert all(name.startswith("sandboxspec.domain") for name in sandbox_imports)
    assert not imports & {
        "sandboxspec.config",
        "sandboxspec.adapters",
        "sandboxspec.services",
        "sandboxspec.entrypoints",
        "sandboxspec.opencode",
        "json",
        "logging",
        "os",
        "pathlib",
        "shutil",
        "subprocess",
        "tarfile",
        "yaml",
    }
    external = imports - sandbox_imports
    assert all(
        name == "__future__" or name.split(".")[0] in sys.stdlib_module_names for name in external
    )


def test_opencode_store_adapter_boundaries() -> None:
    imports = _imports(_ROOT / "adapters/opencode_store.py")
    sandbox_imports = {name for name in imports if name.startswith("sandboxspec.")}
    assert sandbox_imports <= {
        "sandboxspec.adapters.config_files",
        "sandboxspec.domain.errors",
        "sandboxspec.domain.opencode",
        "sandboxspec.services.ports",
    }
    assert not imports & {
        "sandboxspec.config",
        "sandboxspec.opencode",
        "sandboxspec.guest",
        "sandboxspec.project",
    }
    guest_imports = _imports(_ROOT / "adapters/sbx_guest.py")
    assert "sandboxspec.domain.opencode" in guest_imports
    guest_source = (_ROOT / "adapters/sbx_guest.py").read_text(encoding="utf-8")
    assert "def _scan_for_secrets" not in guest_source


def test_domain_opencode_rule_exports_and_deleted_shim() -> None:
    for name in (
        "merge_json",
        "managed_config_matches",
        "find_local_provider_base_urls",
        "resolve_settings_strings",
        "scan_for_secrets",
        "prepare_composed_config",
        "validate_config_document",
        "validate_config_reference",
    ):
        assert callable(getattr(opencode_domain, name))
    assert opencode_domain.find_local_provider_base_urls is find_local_provider_base_urls
    assert opencode_domain.merge_json is merge_json
    assert not hasattr(opencode_domain, "_find_local_provider_base_urls")
    assert not hasattr(opencode_domain, "_resolve_settings_strings")
    assert not hasattr(opencode_domain, "_scan_for_secrets")
    assert not (_ROOT / "opencode.py").exists()


def test_production_consumers_no_longer_import_opencode_shim() -> None:
    for path in sorted(_ROOT.rglob("*.py")):
        imports = _imports(path)
        assert "sandboxspec.opencode" not in imports, path
    for relative in (
        "bootstrap.py",
        "adapters/opencode_store.py",
        "services/project_context.py",
        "services/project_commissioning.py",
        "services/backup_project.py",
        "services/provision_project.py",
        "services/reconcile_project.py",
        "services/restore_project.py",
        "services/verify_project.py",
        "entrypoints/commands/init.py",
        "entrypoints/commands/provision.py",
        "entrypoints/commands/reconcile.py",
        "entrypoints/commands/verify.py",
    ):
        assert "sandboxspec.opencode" not in _imports(_ROOT / relative), relative


def test_merge_json_nested_objects_arrays_scalars_and_mutation() -> None:
    base = {"a": {"b": 1, "c": [1, 2]}, "d": [1], "scalar": "old"}
    override = {"a": {"c": [3], "x": "new"}, "d": [2], "scalar": "new", "added": True}
    merged = merge_json(base, override)
    assert merged == {
        "a": {"b": 1, "c": [3], "x": "new"},
        "d": [2],
        "scalar": "new",
        "added": True,
    }
    assert list(merged) == ["a", "d", "scalar", "added"]
    assert base == {"a": {"b": 1, "c": [1, 2]}, "d": [1], "scalar": "old"}
    assert merged is not base
    assert merge_json([1], {"a": 1}) == {"a": 1}
    assert merge_json({"a": 1}, [1]) == [1]
    assert merge_json("base", "override") == "override"


def test_managed_config_matches_exact_messages_order_and_type_distinction() -> None:
    desired = {"a": 1, "b": {"c": 2, "d": [1], "e": True}, "f": {"g": 1}}
    actual = {"a": 2, "b": {"c": 3, "d": [2], "e": 1, "extra": 0}, "f": []}
    assert managed_config_matches(desired, actual) == [
        "$.a: expected 1, observed 2",
        "$.b.c: expected 2, observed 3",
        "$.b.d: list differs",
        "$.b.e: expected True, observed 1",
        "$.f: expected object",
    ]
    true_value = True
    false_value = False
    assert managed_config_matches(true_value, 1) == ["$: expected True, observed 1"]
    assert managed_config_matches(1, true_value) == ["$: expected 1, observed True"]
    assert managed_config_matches(false_value, 0) == ["$: expected False, observed 0"]
    assert managed_config_matches([1], [2]) == ["$: list differs"]


def test_managed_config_matches_allows_preserved_keys_and_missing_paths() -> None:
    desired = {"providers": {"local": {"settings": {"baseURL": "http://x"}}}}
    actual = {"providers": {"local": {"settings": {}}}, "mcp": {"native": True}}
    assert managed_config_matches(desired, actual) == [
        "$.providers.local.settings.baseURL: missing"
    ]
    assert managed_config_matches(desired, {**desired, "mcp": {"native": True}}) == []


def test_find_local_provider_base_urls_paths_order_and_settings_only() -> None:
    node = {
        "providers": {
            "second": {
                "settings": {
                    "baseURL": "http://b",
                    "nested": {"baseURL": "http://ignored"},
                }
            },
            "first": {
                "baseURL": "http://not-settings",
                "settings": {
                    "baseURL": "http://a",
                    "items": [{"baseURL": "http://ignored-list"}],
                },
            },
            "list": [{"settings": {"baseURL": "http://list"}}],
            "number": {"settings": {"baseURL": 5}},
        }
    }
    assert find_local_provider_base_urls(node) == [
        (("providers", "second", "settings"), "http://b"),
        (("providers", "first", "settings"), "http://a"),
        (("providers", "list", "0", "settings"), "http://list"),
    ]
    assert find_local_provider_base_urls({"settings": {"baseURL": "http://root"}}) == [
        (("settings",), "http://root")
    ]
    assert find_local_provider_base_urls({"baseURL": "http://root"}) == []


def test_resolve_settings_strings_nested_values_and_scalars() -> None:
    value = {
        "baseURL": "http://${HOST}:11434/v1",
        "headers": {"X-Test": "${TOKEN}", "fixed": "plain"},
        "list": ["${TOKEN}", 5, True, None],
    }
    assert resolve_settings_strings(value, {"HOST": "127.0.0.1", "TOKEN": "secret"}, "where") == {
        "baseURL": "http://127.0.0.1:11434/v1",
        "headers": {"X-Test": "secret", "fixed": "plain"},
        "list": ["secret", 5, True, None],
    }
    assert resolve_settings_strings("plain", None, "where") == "plain"
    assert resolve_settings_strings(5, None, "where") == 5


@pytest.mark.parametrize(
    ("value", "variables", "where", "message"),
    [
        (
            "http://${MISSING}:1/v1",
            {"OTHER": "value"},
            "providers.p.settings.baseURL",
            "providers.p.settings.baseURL references undefined variable: MISSING",
        ),
        (
            "${EMPTY}",
            {"EMPTY": ""},
            "providers.p.settings.list[0]",
            "providers.p.settings.list[0] references empty variable: EMPTY",
        ),
        (
            "${BROKEN",
            {},
            "providers.p.settings.headers.X",
            "providers.p.settings.headers.X has an unterminated variable placeholder",
        ),
        (
            "${lower}",
            {},
            "providers.p.settings.headers.X",
            "providers.p.settings.headers.X has an invalid variable placeholder: ${lower}",
        ),
        (
            "${OUTER}",
            {"OUTER": "${INNER}"},
            "providers.p.settings.headers.X",
            "providers.p.settings.headers.X contains nested variable placeholder after resolution",
        ),
    ],
)
def test_resolve_settings_strings_exact_errors(
    value: str,
    variables: dict[str, str],
    where: str,
    message: str,
) -> None:
    with pytest.raises(ConfigError) as exc:
        resolve_settings_strings(value, variables, where)
    assert str(exc.value) == message


def test_resolve_settings_strings_undefined_with_none_variables() -> None:
    with pytest.raises(ConfigError) as exc:
        resolve_settings_strings("${MISSING}", None, "providers.p.settings.baseURL")
    assert str(exc.value) == ("providers.p.settings.baseURL references undefined variable: MISSING")


def test_scan_for_secrets_token_only_and_private_key() -> None:
    with pytest.raises(SecurityBlock) as exc:
        scan_for_secrets(f'{{"apiKey": "{_SAMPLE_VALUE}"}}', "config/opencode/secret.json")
    assert str(exc.value) == (
        "credential-shaped value in native OpenCode config: config/opencode/secret.json"
    )
    assert scan_for_secrets(f'{{"apiKey": "{_PRIVATE_KEY}"}}', "private.json") is None
    assert scan_for_secrets('{"model": "local/llama"}', "plain.json") is None


def test_validate_config_reference_and_document_exact_messages() -> None:
    assert validate_config_reference(".json", "config/opencode/base.json") is None
    with pytest.raises(SecurityBlock) as exc:
        validate_config_reference(".jsonc", "config/opencode/base.jsonc")
    assert str(exc.value) == (
        "JSONC is not enabled in this release without a native parser: config/opencode/base.jsonc"
    )
    document: dict[str, object] = {"model": "local/llama"}
    assert validate_config_document(document, "config/opencode/base.json") is document
    for value in ([], "text", 5, None):
        with pytest.raises(SecurityBlock) as exc:
            validate_config_document(value, "config/opencode/base.json")
        assert str(exc.value) == (
            "OpenCode config must be a JSON object: config/opencode/base.json"
        )


def test_opencode_store_port_protocol_and_missing_catalog_error(tmp_path: Path) -> None:
    store, resolver = _store_with(tmp_path, {"base.json": '{"model": "local/llama"}'})
    assert isinstance(resolver, ports.CatalogReferenceResolver)
    assert isinstance(store, ports.OpenCodeStore)
    assert isinstance(OpenCodeStore(), ports.OpenCodeStore)
    assert store.compose_config(
        OpenCodeCompositionRequest(files=["base.json"], inference_mode="hosted")
    ) == {"model": "local/llama"}
    with pytest.raises(CapabilityError) as exc:
        OpenCodeStore().compose_config(
            OpenCodeCompositionRequest(files=["base.json"], inference_mode="hosted")
        )
    assert str(exc.value) == "OpenCode composition requires a catalog resolver"


def test_store_write_method_matches_writer_bytes_and_mode(tmp_path: Path) -> None:
    composed = {"b": [2, 1], "a": {"value": "café"}}
    module_target = tmp_path / "module.json"
    store_target = tmp_path / "store.json"
    assert write_composed_config(module_target, composed) == module_target
    assert OpenCodeStore().write_composed_config(store_target, composed) == store_target
    assert store_target.read_bytes() == module_target.read_bytes()
    assert store_target.read_bytes() == (
        json.dumps(composed, indent=2, sort_keys=True) + "\n"
    ).encode("utf-8")
    assert store_target.stat().st_mode & 0o777 == 0o600


def test_prepare_composed_config_resolves_provider_settings_in_place() -> None:
    composed: dict[str, object] = {
        "model": "external/model",
        "providers": {
            "first": {
                "settings": {
                    "baseURL": "http://${HOST}:11434/v1",
                    "list": ["${TOKEN}", "fixed"],
                }
            },
            "second": {"settings": {"label": "kept"}},
            "third": {"name": "no settings"},
        },
    }
    result = prepare_composed_config(
        composed,
        inference_mode="hosted",
        variables={"HOST": "127.0.0.1", "TOKEN": "local-token"},
    )
    assert result is composed
    assert composed["providers"]["first"]["settings"] == {
        "baseURL": "http://127.0.0.1:11434/v1",
        "list": ["local-token", "fixed"],
    }
    assert composed["providers"]["second"]["settings"] == {"label": "kept"}
    assert composed["providers"]["third"] == {"name": "no settings"}
    missing = {"providers": {"second": {"settings": {"label": "${MISSING}"}}}}
    with pytest.raises(ConfigError) as exc:
        prepare_composed_config(missing, inference_mode="hosted", variables={"HOST": "x"})
    assert str(exc.value) == (
        "providers.second.settings.label references undefined variable: MISSING"
    )


def test_prepare_composed_config_skips_local_checks_for_hosted_mode() -> None:
    composed = {"model": "other/model", "providers": {"local": {"settings": {"baseURL": 1}}}}
    assert (
        prepare_composed_config(composed, local_endpoint=None, inference_mode="hosted") is composed
    )


def test_prepare_composed_config_rejects_non_object() -> None:
    for value in ([], "text", 5):
        with pytest.raises(SecurityBlock) as exc:
            prepare_composed_config(value, inference_mode="hosted")
        assert str(exc.value) == "composed OpenCode config is not an object"


@pytest.mark.parametrize(
    ("composed", "endpoint", "message"),
    [
        (
            {
                "model": "other/model",
                "providers": {"local": {"settings": {"baseURL": _ENDPOINT}}},
            },
            None,
            "local-only project has no project inference.local.endpoint",
        ),
        (
            {
                "model": "other/model",
                "providers": {"local": {"settings": {"baseURL": _ENDPOINT}}},
            },
            _ENDPOINT,
            "local-only projects must select a model under the native 'local' provider",
        ),
        (
            {"model": 5, "providers": {"local": {"settings": {"baseURL": _ENDPOINT}}}},
            _ENDPOINT,
            "local-only projects must select a model under the native 'local' provider",
        ),
        (
            {"model": "local/llama"},
            _ENDPOINT,
            "local-only project has no native local provider baseURL",
        ),
        (
            {
                "model": "local/llama",
                "providers": {"local": {"settings": {"baseURL": "http://192.0.2.1:1234/v1"}}},
            },
            _ENDPOINT,
            "local inference endpoint in OpenCode JSON disagrees with project "
            "inference.local.endpoint: providers.local.settings = "
            "'http://192.0.2.1:1234/v1' != 'http://127.0.0.1:11434/v1'",
        ),
    ],
)
def test_prepare_composed_config_local_only_validation_order_and_messages(
    composed: dict[str, object],
    endpoint: str | None,
    message: str,
) -> None:
    with pytest.raises(SecurityBlock) as exc:
        prepare_composed_config(
            composed,
            local_endpoint=endpoint,
            inference_mode="local-only",
        )
    assert str(exc.value) == message


def test_prepare_composed_config_resolves_before_local_validation() -> None:
    composed = {
        "model": "local/llama",
        "providers": {"local": {"settings": {"baseURL": "${ENDPOINT}"}}},
    }
    result = prepare_composed_config(
        composed,
        local_endpoint=_ENDPOINT,
        inference_mode="local-only",
        variables={"ENDPOINT": _ENDPOINT},
    )
    assert result is composed
    assert composed["providers"]["local"]["settings"]["baseURL"] == _ENDPOINT
    bad = {
        "model": "local/llama",
        "providers": {"local": {"settings": {"baseURL": "${ENDPOINT}"}}},
    }
    with pytest.raises(SecurityBlock) as exc:
        prepare_composed_config(
            bad,
            local_endpoint=_ENDPOINT,
            inference_mode="local-only",
            variables={"ENDPOINT": "http://192.0.2.1:1234/v1"},
        )
    assert str(exc.value) == (
        "local inference endpoint in OpenCode JSON disagrees with project "
        "inference.local.endpoint: providers.local.settings = "
        "'http://192.0.2.1:1234/v1' != 'http://127.0.0.1:11434/v1'"
    )


def test_prepare_composed_config_preserves_no_rescan_after_resolution() -> None:
    composed = {"providers": {"local": {"settings": {"apiKey": "${API_KEY}"}}}}
    result = prepare_composed_config(
        composed,
        inference_mode="hosted",
        variables={"API_KEY": _SAMPLE_VALUE},
    )
    assert result["providers"]["local"]["settings"]["apiKey"] == _SAMPLE_VALUE


def test_opencode_store_resolver_arguments_merge_order_and_port_parity(tmp_path: Path) -> None:
    base = {
        "model": "external/base",
        "providers": {"p": {"settings": {"baseURL": "http://old", "extra": True}}},
        "list": [1],
    }
    override = {
        "model": "external/new",
        "providers": {"p": {"settings": {"baseURL": "http://new"}}},
        "list": [2],
    }
    store, resolver = _store_with(
        tmp_path,
        {"first.json": json.dumps(base), "second.json": json.dumps(override)},
    )
    assert isinstance(resolver, ports.CatalogReferenceResolver)
    project_root = tmp_path / "project"
    composed = store.compose_config(
        OpenCodeCompositionRequest(
            files=("first.json", "second.json"),
            inference_mode="hosted",
            project_root=project_root,
        )
    )
    expected_call = {
        "project_root": project_root,
        "allowed_suffixes": (".json", ".jsonc"),
    }
    assert resolver.calls == [
        ("first.json", expected_call),
        ("second.json", expected_call),
    ]
    assert composed == {
        "model": "external/new",
        "providers": {"p": {"settings": {"baseURL": "http://new", "extra": True}}},
        "list": [2],
    }
    assert list(composed) == ["model", "providers", "list"]


def test_opencode_store_scans_raw_before_suffix_and_parse(tmp_path: Path) -> None:
    store, _ = _store_with(
        tmp_path,
        {
            "bad.json": f"{{not-json {_SAMPLE_VALUE}",
            "secret.jsonc": _SAMPLE_VALUE,
            "config.jsonc": '{"model": "x"}',
        },
    )
    with pytest.raises(SecurityBlock) as exc:
        store.compose_config(
            OpenCodeCompositionRequest(files=("bad.json",), inference_mode="hosted")
        )
    assert str(exc.value) == ("credential-shaped value in native OpenCode config: bad.json")
    with pytest.raises(SecurityBlock) as exc:
        store.compose_config(
            OpenCodeCompositionRequest(files=("secret.jsonc",), inference_mode="hosted")
        )
    assert str(exc.value) == ("credential-shaped value in native OpenCode config: secret.jsonc")
    with pytest.raises(SecurityBlock) as exc:
        store.compose_config(
            OpenCodeCompositionRequest(files=("config.jsonc",), inference_mode="hosted")
        )
    assert str(exc.value) == (
        "JSONC is not enabled in this release without a native parser: config.jsonc"
    )


def test_opencode_store_private_key_allowed_and_token_secret_message(tmp_path: Path) -> None:
    store, _ = _store_with(
        tmp_path,
        {
            "private.json": json.dumps({"note": _PRIVATE_KEY}),
            "secret.json": json.dumps({"apiKey": _SAMPLE_VALUE}),
        },
    )
    assert store.compose_config(
        OpenCodeCompositionRequest(files=("private.json",), inference_mode="hosted")
    ) == {"note": _PRIVATE_KEY}
    with pytest.raises(SecurityBlock) as exc:
        store.compose_config(
            OpenCodeCompositionRequest(files=("secret.json",), inference_mode="hosted")
        )
    assert str(exc.value) == ("credential-shaped value in native OpenCode config: secret.json")


@pytest.mark.parametrize(
    ("content", "message"),
    [
        ('{"model": "a", "model": "b"}', "duplicate JSON key: 'model'"),
        ('{"value": NaN}', "non-finite JSON value is not allowed: NaN"),
    ],
)
def test_opencode_store_preserves_strict_json_errors(
    tmp_path: Path,
    content: str,
    message: str,
) -> None:
    store, _ = _store_with(tmp_path, {"invalid.json": content})
    with pytest.raises(ConfigError) as exc:
        store.compose_config(
            OpenCodeCompositionRequest(files=("invalid.json",), inference_mode="hosted")
        )
    assert str(exc.value) == message


def test_opencode_store_rejects_invalid_json_with_config_files_message(tmp_path: Path) -> None:
    store, _ = _store_with(tmp_path, {"broken.json": "{broken"})
    with pytest.raises(ConfigError) as exc:
        store.compose_config(
            OpenCodeCompositionRequest(files=("broken.json",), inference_mode="hosted")
        )
    assert str(exc.value).startswith(f"invalid JSON in {tmp_path / 'broken.json'}:")


@pytest.mark.parametrize("content", ["[]", '"text"', "5"])
def test_opencode_store_rejects_non_object_documents(tmp_path: Path, content: str) -> None:
    store, _ = _store_with(tmp_path, {"document.json": content})
    with pytest.raises(SecurityBlock) as exc:
        store.compose_config(
            OpenCodeCompositionRequest(files=("document.json",), inference_mode="hosted")
        )
    assert str(exc.value) == "OpenCode config must be a JSON object: document.json"


def test_opencode_store_resolves_provider_settings_variables(tmp_path: Path) -> None:
    document = {
        "providers": {
            "external": {
                "settings": {
                    "baseURL": "http://${OLLAMA_HOST}:11434/v1",
                    "headers": {"X-Token": "${TOKEN}"},
                }
            }
        }
    }
    store, _ = _store_with(tmp_path, {"provider.json": json.dumps(document)})
    composed = store.compose_config(
        OpenCodeCompositionRequest(
            files=("provider.json",),
            inference_mode="hosted",
            variables={"OLLAMA_HOST": "192.0.2.5", "TOKEN": "local-token"},
        )
    )
    assert composed["providers"]["external"]["settings"] == {
        "baseURL": "http://192.0.2.5:11434/v1",
        "headers": {"X-Token": "local-token"},
    }


def test_write_composed_config_exact_bytes_mode_and_path(tmp_path: Path) -> None:
    target = tmp_path / "opencode.json"
    composed = {"z": [1, 2], "a": {"b": "café", "c": True}}
    result = write_composed_config(str(target), composed)
    expected = json.dumps(composed, indent=2, sort_keys=True) + "\n"
    assert isinstance(result, Path)
    assert result == target
    assert target.read_bytes() == expected.encode("utf-8")
    assert target.stat().st_mode & 0o777 == 0o600


def test_write_composed_config_propagates_errors(tmp_path: Path) -> None:
    missing = tmp_path / "missing" / "opencode.json"
    with pytest.raises(FileNotFoundError):
        write_composed_config(missing, {})
    with pytest.raises(TypeError):
        write_composed_config(tmp_path / "bad.json", {"bad": object()})


def test_catalog_fixture_composed_hash_and_bytes_parity(repo_root: Path, tmp_path: Path) -> None:
    files = ["config/opencode/base.json", "config/opencode/local.json"]
    composed = OpenCodeStore(repository(repo_root)).compose_config(
        OpenCodeCompositionRequest(
            files=files,
            local_endpoint=_ENDPOINT,
            inference_mode="local-only",
            variables={variables.LOCAL_ENDPOINT_VAR: _ENDPOINT},
        )
    )
    canonical = json.dumps(composed, indent=2, sort_keys=True)
    assert hashlib.sha256(canonical.encode("utf-8")).hexdigest() == (
        "7755faf47a8b259abcc6fa6c08242b13cc01a22c7bd0e4082b0a6951b5fbdaaa"
    )
    target = tmp_path / "composed.json"
    write_composed_config(target, composed)
    payload = target.read_bytes()
    assert payload == (canonical + "\n").encode("utf-8")
    assert hashlib.sha256(payload).hexdigest() == (
        "25abceea51ddde5cd94ef70c3562340cc3cc0a7146a1672a629f54b874c205c8"
    )


def test_store_and_adapter_signatures() -> None:
    signature = inspect.signature(OpenCodeStore.compose_config)
    assert list(signature.parameters) == ["self", "request"]
    request_signature = inspect.signature(OpenCodeCompositionRequest)
    assert list(request_signature.parameters) == [
        "files",
        "inference_mode",
        "local_endpoint",
        "project_root",
        "variables",
    ]
    assert request_signature.parameters["local_endpoint"].default is None
    assert request_signature.parameters["inference_mode"].default is inspect.Parameter.empty
    assert request_signature.parameters["project_root"].default is None
    assert request_signature.parameters["variables"].default is None
    write_signature = inspect.signature(write_composed_config)
    assert list(write_signature.parameters) == ["path", "composed"]
    store_write = inspect.signature(OpenCodeStore.write_composed_config)
    assert list(store_write.parameters) == ["self", "path", "composed"]
    deploy_signature = inspect.signature(SbxGuestGateway.deploy_opencode_config)
    assert list(deploy_signature.parameters) == ["self", "sandbox", "composed_path"]
    assert "confirmed" not in deploy_signature.parameters
    assert list(inspect.signature(SbxGuestGateway.list_sessions).parameters) == [
        "self",
        "sandbox",
        "directory",
    ]
    assert list(inspect.signature(SbxGuestGateway.export_sessions).parameters) == [
        "self",
        "sandbox",
        "directory",
        "destination",
    ]


def test_store_compose_config_forwards_options_to_domain_preparation(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    store, resolver = _store_with(tmp_path, {"a.json": '{"model": "local/llama"}'})
    captured: dict[str, object] = {}

    def fake_prepare(
        composed: dict[str, object],
        *,
        local_endpoint: str | None = None,
        inference_mode: str = "",
        variables: dict[str, str] | None = None,
    ) -> dict[str, object]:
        captured["composed"] = composed
        captured["local_endpoint"] = local_endpoint
        captured["inference_mode"] = inference_mode
        captured["variables"] = variables
        return {"prepared": True}

    monkeypatch.setattr("sandboxspec.adapters.opencode_store.prepare_composed_config", fake_prepare)
    result = store.compose_config(
        OpenCodeCompositionRequest(
            files=["a.json"],
            local_endpoint=_ENDPOINT,
            inference_mode="hosted",
            project_root="projects/demo",
            variables={"A": "B"},
        )
    )
    assert result == {"prepared": True}
    assert resolver.calls == [
        ("a.json", {"project_root": "projects/demo", "allowed_suffixes": (".json", ".jsonc")})
    ]
    assert captured == {
        "composed": {"model": "local/llama"},
        "local_endpoint": _ENDPOINT,
        "inference_mode": "hosted",
        "variables": {"A": "B"},
    }


def test_store_write_method_delegates_to_module_writer(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    sentinel = tmp_path / "out.json"
    calls: list[tuple[object, object]] = []

    def fake_write(path: object, composed: object) -> Path:
        calls.append((path, composed))
        return sentinel

    monkeypatch.setattr("sandboxspec.adapters.opencode_store.write_composed_config", fake_write)
    composed = {"model": "local/x"}
    assert OpenCodeStore().write_composed_config("target.json", composed) == sentinel
    assert calls == [("target.json", composed)]


def test_guest_gateway_deploy_and_session_methods_drive_native_runner(
    tmp_path: Path,
) -> None:
    composed = tmp_path / "config.json"
    composed.write_text('{"model": "local/llama"}', encoding="utf-8")
    calls: list[list[str]] = []

    def handler(argv: list[str], _kwargs: dict[str, object]):
        calls.append(list(argv))
        if argv[:2] == ["sbx", "exec"]:
            command = argv[argv.index("--") + 1 :]
            if command[:1] == ["cat"]:
                return result(argv, stdout=composed.read_text(encoding="utf-8"))
            if command[:2] == ["opencode", "session"] and "list" in command:
                return result(argv, stdout=json.dumps([{"id": "s1"}]))
            if command[:1] == ["opencode"] and "export" in command:
                return result(argv, stdout=json.dumps({"session": "s1"}))
        return result(argv)

    gateway = SbxGuestGateway(FakeRunner(handler))
    assert "confirmed" not in inspect.signature(gateway.deploy_opencode_config).parameters
    outcome = gateway.deploy_opencode_config("demo", composed)
    assert outcome.stdout == '{"model": "local/llama"}'
    assert any(call[:2] == ["sbx", "cp"] for call in calls)
    assert gateway.list_sessions("demo", "/work") == ["s1"]
    assert gateway.export_sessions("demo", "/work", tmp_path) == ["s1"]
    assert (tmp_path / "session-s1.json").is_file()
