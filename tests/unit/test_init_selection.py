"""Focused tests for init selection and scaffold staging."""

from __future__ import annotations

import sys
from collections.abc import Sequence
from pathlib import Path
from types import SimpleNamespace

import pytest

from sandboxspec import bootstrap
from sandboxspec.domain import scaffold as scaffold_domain
from sandboxspec.domain.catalog import CatalogEntry
from sandboxspec.domain.errors import Cancelled, ConfigError, ConflictError
from sandboxspec.domain.operations import WorkspaceMountMode
from sandboxspec.domain.scaffold import (
    DEFAULT_LLM_ENDPOINT_TEMPLATE,
    DEFAULT_LOCAL_ENDPOINT,
    InitSelection,
    ScaffoldResult,
    TemplateMatch,
)
from sandboxspec.entrypoints import tui as entrypoint_tui
from sandboxspec.entrypoints.commands import init as init_command
from sandboxspec.services.ports import ScaffoldFileWriteRequest
from sandboxspec.services.scaffold_project import (
    ScaffoldProjectPorts,
    ScaffoldProjectRequest,
    ScaffoldProjectService,
    StarterProfilesRequest,
    ValidateStarterProfilesRequest,
)


class _FakeScaffoldService:
    """Recording in-memory scaffold service used by init selection tests."""

    def __init__(self) -> None:
        self.events: list[tuple[object, ...]] = []
        self.root = Path("/project")
        self.templates: list[CatalogEntry] = []
        self.matches: list[TemplateMatch] = []
        self.profiles: list[CatalogEntry] = []
        self.recommended_profiles: list[str] = []
        self.starter_profile_list: list[str] = []
        self.template_descriptions: dict[str, tuple[str, str] | Exception] = {}
        self.profile_descriptions: dict[str, str | Exception] = {}
        self.template_chain_errors: dict[str, Exception] = {}
        self.templates_dir = Path("/catalog/config/templates")
        self.validated_profiles: list[str] | None = None
        self.existing_root: Path | None = None
        self.scaffold_calls: list[ScaffoldProjectRequest] = []
        self.scaffold_result: ScaffoldResult | None = None

    def require_project_directory(self, project_root: str | Path) -> Path:
        self.events.append(("require_project_directory", str(project_root)))
        return self.root

    def template_chain(self, name: str, project_root: str | Path | None = None) -> SimpleNamespace:
        self.events.append(("template_chain", name, project_root))
        if name in self.template_chain_errors:
            raise self.template_chain_errors[name]
        return SimpleNamespace(recommended_profiles=list(self.recommended_profiles))

    def list_templates(self, project_root: str | Path | None = None) -> list[CatalogEntry]:
        self.events.append(("list_templates", project_root))
        return list(self.templates)

    def match_templates(self, project_root: str | Path) -> list[TemplateMatch]:
        self.events.append(("match_templates", project_root))
        return list(self.matches)

    def catalog_templates_dir(self) -> Path:
        self.events.append(("catalog_templates_dir",))
        return self.templates_dir

    def template_description(
        self, name: str, project_root: str | Path | None = None
    ) -> tuple[str, str]:
        self.events.append(("template_description", name, project_root))
        value = self.template_descriptions.get(name, ("", ""))
        if isinstance(value, Exception):
            raise value
        return value

    def starter_profiles(self, request: StarterProfilesRequest) -> list[str]:
        self.events.append(
            (
                "starter_profiles",
                request.template_name,
                request.project_root,
                tuple(request.extra_profiles),
                tuple(request.excluded_profiles),
                request.inference_mode,
            )
        )
        return list(self.starter_profile_list)

    def list_profiles(self, project_root: str | Path | None = None) -> list[CatalogEntry]:
        self.events.append(("list_profiles", project_root))
        return list(self.profiles)

    def profile_description(self, name: str, project_root: str | Path | None = None) -> str:
        self.events.append(("profile_description", name, project_root))
        value = self.profile_descriptions.get(name, "")
        if isinstance(value, Exception):
            raise value
        return value

    def resolve_named_profile(self, name: str, project_root: str | Path | None = None) -> Path:
        self.events.append(("resolve_named_profile", name, project_root))
        return Path(f"/catalog/profiles/{name}.yaml")

    def validate_starter_profiles(self, request: ValidateStarterProfilesRequest) -> list[str]:
        self.events.append(
            (
                "validate_starter_profiles",
                tuple(request.profiles),
                request.project_root,
                request.inference_mode,
            )
        )
        if self.validated_profiles is not None:
            return list(self.validated_profiles)
        return list(request.profiles)

    def existing_project_root(self, directory: str | Path) -> Path | None:
        self.events.append(("existing_project_root", str(directory)))
        return self.existing_root

    def scaffold_project(self, request: ScaffoldProjectRequest) -> ScaffoldResult:
        self.scaffold_calls.append(request)
        assert self.scaffold_result is not None
        return self.scaffold_result


class _FakeApp:
    """Minimal app receiver for init main dispatch tests."""

    def __init__(self, catalog_root: Path) -> None:
        self.catalog = catalog_root
        self.settings = object()

    def catalog_root(self) -> Path:
        return self.catalog


def _entry(kind: str, name: str, source: str = "shipped") -> CatalogEntry:
    return CatalogEntry(kind, name, Path(f"/catalog/{kind}/{name}.yaml"), source)


def _install_fake_service(
    monkeypatch: pytest.MonkeyPatch, service: _FakeScaffoldService
) -> list[tuple[tuple[object, ...], dict[str, object]]]:
    calls: list[tuple[tuple[object, ...], dict[str, object]]] = []

    def build(*args: object, **kwargs: object) -> _FakeScaffoldService:
        calls.append((args, dict(kwargs)))
        return service

    monkeypatch.setattr(bootstrap, "build_scaffold_project_service", build)
    return calls


def _script_prompts(monkeypatch: pytest.MonkeyPatch, answers: list[str]) -> list[str]:
    prompts: list[str] = []
    iterator = iter(answers)

    def read(prompt: str) -> str:
        prompts.append(prompt)
        return next(iterator)

    monkeypatch.setattr(init_command, "_read_prompt", read)
    return prompts


def _patch_console(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delitem(sys.modules, "sandboxspec.scaffold", raising=False)
    monkeypatch.setattr(entrypoint_tui, "raw_mode_supported", lambda: False)


def test_template_default_rule_branches() -> None:
    entries = [_entry("templates", "base"), _entry("templates", "python")]
    unique = [TemplateMatch("python", "shipped", 10, ("pyproject.toml",))]
    tied = [
        TemplateMatch("python", "shipped", 10, ("pyproject.toml",)),
        TemplateMatch("rust", "user", 10, ("Cargo.toml",)),
    ]
    assert init_command._default_template("rust", unique, unique, entries) == "rust"
    assert init_command._default_template(None, unique, unique, entries) == "python"
    assert init_command._default_template(None, [], [], entries) == "base"
    assert init_command._default_template(None, [], [], [_entry("templates", "python")]) is None
    assert init_command._default_template(None, tied, tied, entries) is None


def test_template_phase_validates_explicit_before_listing(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    service = _FakeScaffoldService()
    service.root = tmp_path / "project"
    service.templates = [_entry("templates", "base")]
    service.template_chain_errors["bad"] = ConfigError("bad template")
    _install_fake_service(monkeypatch, service)
    with pytest.raises(ConfigError, match="bad template"):
        init_command._choose_template(tmp_path / "catalog", service, service.root, "bad")
    assert service.events == [("template_chain", "bad", service.root)]


def test_interactive_selection_requires_usable_templates(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    service = _FakeScaffoldService()
    service.root = tmp_path / "project"
    service.templates_dir = tmp_path / "catalog/config/templates"
    _install_fake_service(monkeypatch, service)
    with pytest.raises(ConfigError) as excinfo:
        init_command._interactive_selection(
            tmp_path / "project",
            tmp_path / "catalog",
            template=None,
            extra_profiles=(),
            excluded_profiles=(),
            connection="desktop-ssh",
            host_workspace=False,
        )
    assert str(excinfo.value) == (
        f"catalog has no usable starter template under {service.templates_dir}"
    )
    assert service.events == [
        ("require_project_directory", str(tmp_path / "project")),
        ("list_templates", service.root),
        ("catalog_templates_dir",),
    ]


def test_template_phase_reports_multiple_matches_and_uses_tui_default(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    service = _FakeScaffoldService()
    root = tmp_path / "project"
    service.root = root
    service.templates = [_entry("templates", "python"), _entry("templates", "rust", "user")]
    service.matches = [
        TemplateMatch("python", "shipped", 10, ("pyproject.toml",)),
        TemplateMatch("rust", "user", 10, ("Cargo.toml",)),
    ]
    service.template_descriptions = {
        "python": ("Python tooling", " (detects: pyproject.toml; priority 10)"),
        "rust": ("Rust tooling", " (detects: Cargo.toml; priority 10)"),
    }
    _install_fake_service(monkeypatch, service)
    monkeypatch.setattr(entrypoint_tui, "raw_mode_supported", lambda: True)
    select_calls: list[tuple[str, list[entrypoint_tui.Option], object]] = []

    def select_one(
        title: str, options: Sequence[entrypoint_tui.Option], *, default: str | None = None
    ) -> str:
        select_calls.append((title, list(options), default))
        return "python"

    monkeypatch.setattr(entrypoint_tui, "select_one", select_one)
    chosen = init_command._choose_template(tmp_path / "catalog", service, root, None)
    assert chosen == "python"
    assert select_calls == [
        (
            "Select a template",
            [
                entrypoint_tui.Option(
                    "python",
                    "python",
                    hint="[shipped]",
                    description="Python tooling",
                    detail="(detects: pyproject.toml; priority 10)",
                ),
                entrypoint_tui.Option(
                    "rust",
                    "rust",
                    hint="[user]",
                    description="Rust tooling",
                    detail="(detects: Cargo.toml; priority 10)",
                ),
            ],
            None,
        )
    ]
    output = capsys.readouterr().out
    assert output == (
        "Multiple templates match this project: python (pyproject.toml), rust (Cargo.toml)\n"
    )
    assert service.events[-1] == ("template_chain", "python", root)


def test_template_phase_reports_no_match_and_console_retries(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    service = _FakeScaffoldService()
    root = tmp_path / "project"
    service.root = root
    service.templates = [
        _entry("templates", "python"),
        _entry("templates", "broken", "user"),
    ]
    service.template_descriptions = {
        "python": ("Python tooling", " (detects: pyproject.toml; priority 10)"),
        "broken": ConfigError("invalid template"),
    }
    _install_fake_service(monkeypatch, service)
    _patch_console(monkeypatch)
    prompts = _script_prompts(monkeypatch, ["", "3", "nope", "python"])
    assert init_command._choose_template(tmp_path / "catalog", service, root, None) == "python"
    assert prompts == [
        "Select template [1-2 or name]: ",
        "Select template [1-2 or name]: ",
        "Select template [1-2 or name]: ",
        "Select template [1-2 or name]: ",
    ]
    assert capsys.readouterr().out == (
        "No template detection pattern matched this project.\n"
        "Available templates:\n"
        "  1. python [shipped] Python tooling (detects: pyproject.toml; priority 10)\n"
        "  2. broken [user] [invalid: invalid template]\n"
        "Select a template explicitly.\n"
        "Choose a number between 1 and 2.\n"
        "Unknown template: nope\n"
    )
    assert service.events[-1] == ("template_chain", "python", root)


def test_console_template_default_blank_uses_prompt_suffix(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    service = _FakeScaffoldService()
    entries = [_entry("templates", "base"), _entry("templates", "python")]
    service.template_descriptions = {
        "base": ("Base", ""),
        "python": ("Python", ""),
    }
    prompts = _script_prompts(monkeypatch, [""])
    assert init_command._choose_template_console(service, entries, tmp_path, "python") == "python"
    assert prompts == ["Select template [1-2 or name] [default: python]: "]
    assert "Available templates:" in capsys.readouterr().out


def test_inference_selection_defaults_and_mapping(monkeypatch: pytest.MonkeyPatch) -> None:
    _patch_console(monkeypatch)
    prompts = _script_prompts(monkeypatch, ["", ""])
    assert init_command._choose_inference_mode("local-only") == "local-only"
    assert init_command._choose_inference_mode("hosted") == "hosted"
    assert prompts == [
        "Inference (local/hosted) [default: local]: ",
        "Inference (local/hosted) [default: hosted]: ",
    ]


def test_inference_selection_choices_and_invalid_feedback(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    _patch_console(monkeypatch)
    prompts = _script_prompts(monkeypatch, ["cloud", "hosted", "local"])
    assert init_command._choose_inference_mode("local-only") == "hosted"
    assert init_command._choose_inference_mode("hosted") == "local-only"
    assert prompts == [
        "Inference (local/hosted) [default: local]: ",
        "Inference (local/hosted) [default: local]: ",
        "Inference (local/hosted) [default: hosted]: ",
    ]
    assert capsys.readouterr().out == "Choose one of: local, hosted\n"


def test_console_profile_toggles_listing_messages_and_resolution(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    service = _FakeScaffoldService()
    root = tmp_path / "project"
    entries = [
        _entry("profiles", "base"),
        _entry("profiles", "git"),
        _entry("profiles", "local-llm"),
        _entry("profiles", "local-only"),
        _entry("profiles", "broken", "user"),
    ]
    service.profile_descriptions = {
        "base": "Base",
        "git": "Git",
        "local-llm": "Local LLM",
        "local-only": "Local only",
        "broken": ConfigError("bad profile"),
    }
    prompts = _script_prompts(
        monkeypatch,
        ["2, 4", "git, bogus, 99, local-llm", "local-llm", " , "],
    )
    selected = ["base", "local-llm"]
    result = init_command._choose_profiles_console(
        service, entries, root, selected, {"base", "git"}
    )
    assert result is selected
    assert selected == ["base", "local-only", "local-llm"]
    assert prompts == ["Toggle profiles by name/number (comma-separated, blank to continue): "] * 4
    assert [event for event in service.events if event[0] == "resolve_named_profile"] == [
        ("resolve_named_profile", "git", root),
        ("resolve_named_profile", "local-only", root),
        ("resolve_named_profile", "local-llm", root),
    ]
    assert capsys.readouterr().out == (
        "Available profiles:\n"
        "  1. base [shipped] [selected, recommended] Base\n"
        "  2. git [shipped] [recommended] Git\n"
        "  3. local-llm [shipped] [selected, default for local inference] Local LLM\n"
        "  4. local-only [shipped] [default for local inference] Local only\n"
        "  5. broken [user] [invalid: bad profile]\n"
        "Added git.\n"
        "Added local-only.\n"
        "Removed git.\n"
        "Unknown profile: bogus\n"
        "Choose a number between 1 and 5.\n"
        "Removed local-llm.\n"
        "Added local-llm.\n"
    )


@pytest.mark.parametrize("answer", ["", "   ", " , "])
def test_console_profiles_blank_or_empty_tokens_stop(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
    answer: str,
    capsys: pytest.CaptureFixture[str],
) -> None:
    service = _FakeScaffoldService()
    entries = [_entry("profiles", "base")]
    service.profile_descriptions = {"base": "Base"}
    prompts = _script_prompts(monkeypatch, [answer])
    selected = ["base"]
    result = init_command._choose_profiles_console(service, entries, tmp_path, selected, set())
    assert result == ["base"]
    assert prompts == ["Toggle profiles by name/number (comma-separated, blank to continue): "]
    assert service.events == [("profile_description", "base", tmp_path)]
    assert "Available profiles:" in capsys.readouterr().out


def test_profile_options_tags_and_invalid_rows(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    service = _FakeScaffoldService()
    entries = [
        _entry("profiles", "base"),
        _entry("profiles", "local-only"),
        _entry("profiles", "broken", "user"),
        _entry("profiles", "other"),
    ]
    service.profile_descriptions = {
        "base": "Base",
        "local-only": "Local only",
        "broken": ConfigError("bad"),
        "other": "Other",
    }
    _install_fake_service(monkeypatch, service)
    options = init_command._profile_options(
        tmp_path / "catalog",
        entries,
        tmp_path / "root",
        {"base", "local-only", "other"},
    )
    assert options == [
        entrypoint_tui.Option(
            value="base",
            label="base",
            hint="[shipped]",
            description="(recommended) Base",
        ),
        entrypoint_tui.Option(
            value="local-only",
            label="local-only",
            hint="[shipped]",
            description="(default for local inference) Local only",
        ),
        entrypoint_tui.Option(
            value="broken",
            label="broken",
            hint="[user]",
            description="[invalid: bad]",
            disabled=True,
        ),
        entrypoint_tui.Option(
            value="other",
            label="other",
            hint="[shipped]",
            description="(recommended) Other",
        ),
    ]


def test_choose_profiles_tui_forwards_selection_and_validates(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    service = _FakeScaffoldService()
    root = tmp_path / "project"
    catalog = (tmp_path / "catalog").resolve()
    service.root = root
    service.recommended_profiles = ["base", "python"]
    service.starter_profile_list = ["base", "local-only"]
    service.profiles = [_entry("profiles", "base"), _entry("profiles", "local-only")]
    service.profile_descriptions = {"base": "Base", "local-only": "Local only"}
    builds = _install_fake_service(monkeypatch, service)
    monkeypatch.setattr(entrypoint_tui, "raw_mode_supported", lambda: True)
    select_many_calls: list[tuple[str, list[entrypoint_tui.Option], list[str], list[str]]] = []

    def select_many(
        title: str,
        options: Sequence[entrypoint_tui.Option],
        *,
        selected: Sequence[str] = (),
        locked: Sequence[str] = (),
    ) -> list[str]:
        select_many_calls.append((title, list(options), list(selected), list(locked)))
        return ["base", "local-only", "extra"]

    monkeypatch.setattr(entrypoint_tui, "select_many", select_many)
    result = init_command._choose_profiles(
        catalog,
        service,
        root,
        template="python",
        extra_profiles=("git",),
        excluded_profiles=("vscode",),
        inference_mode="hosted",
    )
    assert result == ["base", "local-only", "extra"]
    assert select_many_calls == [
        (
            "Select network profiles",
            [
                entrypoint_tui.Option(
                    "base",
                    "base",
                    hint="[shipped]",
                    description="(recommended) Base",
                ),
                entrypoint_tui.Option(
                    "local-only",
                    "local-only",
                    hint="[shipped]",
                    description="(default for local inference) Local only",
                ),
            ],
            ["base", "local-only"],
            [],
        )
    ]
    assert service.events[:3] == [
        ("template_chain", "python", root),
        ("starter_profiles", "python", root, ("git",), ("vscode",), "hosted"),
        ("list_profiles", root),
    ]
    assert service.events[-1] == (
        "validate_starter_profiles",
        ("base", "local-only", "extra"),
        root,
        "hosted",
    )
    assert builds == [((catalog,), {})]


def test_interactive_selection_console_flow_and_call_order(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    service = _FakeScaffoldService()
    root = tmp_path / "project"
    catalog = (tmp_path / "catalog").resolve()
    service.root = root
    service.templates = [_entry("templates", "base"), _entry("templates", "python")]
    service.matches = [TemplateMatch("python", "shipped", 10, ("pyproject.toml",))]
    service.template_descriptions = {
        "base": ("Base template", ""),
        "python": ("Python template", " (detects: pyproject.toml; priority 10)"),
    }
    service.recommended_profiles = ["base", "python"]
    service.starter_profile_list = ["base", "local-only"]
    service.profiles = [_entry("profiles", "base"), _entry("profiles", "local-only")]
    service.profile_descriptions = {"base": "Base", "local-only": "Local only"}
    builds = _install_fake_service(monkeypatch, service)
    _patch_console(monkeypatch)
    prompts = _script_prompts(monkeypatch, ["", "", "", "", ""])
    selection = init_command._interactive_selection(
        tmp_path / "project",
        tmp_path / "catalog",
        template=None,
        extra_profiles=("git",),
        excluded_profiles=("vscode",),
        connection="desktop-ssh",
        host_workspace=False,
    )
    assert selection == InitSelection(
        template="python",
        profiles=("base", "local-only"),
        connection="desktop-ssh",
        host_workspace=False,
        inference_mode="local-only",
    )
    assert prompts == [
        "Select template [1-2 or name] [default: python]: ",
        "Inference (local/hosted) [default: local]: ",
        "Toggle profiles by name/number (comma-separated, blank to continue): ",
        "Connection (desktop-ssh/managed-server) [default: desktop-ssh]: ",
        "Workspace mount (none/host) [default: none]: ",
    ]
    output = capsys.readouterr().out
    assert output == (
        "Detected template: python (matched: pyproject.toml)\n"
        "Available templates:\n"
        "  1. base [shipped] Base template\n"
        "  2. python [shipped] Python template (detects: pyproject.toml; priority 10)\n"
        "Available profiles:\n"
        "  1. base [shipped] [selected, recommended] Base\n"
        "  2. local-only [shipped] [selected, default for local inference] Local only\n"
        "Selected init configuration:\n"
        "  template: python\n"
        "  inference: local-only\n"
        "  profiles: base, local-only\n"
        "  connection: desktop-ssh\n"
        "  workspace mount: none\n"
    )
    assert builds == [((catalog,), {})]
    assert service.events == [
        ("require_project_directory", str(tmp_path / "project")),
        ("list_templates", root),
        ("match_templates", root),
        ("template_description", "base", root),
        ("template_description", "python", root),
        ("template_chain", "python", root),
        ("template_chain", "python", root),
        ("starter_profiles", "python", root, ("git",), ("vscode",), "local-only"),
        ("list_profiles", root),
        ("profile_description", "base", root),
        ("profile_description", "local-only", root),
        ("validate_starter_profiles", ("base", "local-only"), root, "local-only"),
    ]


def _assert_tui_selection_calls(
    select_one_calls: list[tuple[str, list[entrypoint_tui.Option], object]],
    select_many_calls: list[tuple[str, list[entrypoint_tui.Option], list[str], list[str]]],
) -> None:
    assert [call[0] for call in select_one_calls] == [
        "Select a template",
        "Inference",
        "Connection",
        "Workspace mount",
    ]
    assert [call[2] for call in select_one_calls] == [
        "python",
        "hosted",
        "managed-server",
        "host",
    ]
    assert [option.value for option in select_one_calls[0][1]] == ["base", "python"]
    assert [(o.value, o.label, o.description) for o in select_one_calls[1][1]] == [
        ("local", "local", "local inference endpoint (local-only egress)"),
        ("hosted", "hosted", "external/hosted provider inference"),
    ]
    assert [(o.value, o.label, o.description) for o in select_one_calls[2][1]] == [
        ("desktop-ssh", "desktop-ssh", "native Desktop SSH to the sandbox"),
        ("managed-server", "managed-server", "managed OpenCode service on loopback"),
    ]
    assert [(o.value, o.label, o.description) for o in select_one_calls[3][1]] == [
        ("none", "none", "mountless guest workspace"),
        ("host", "host", "mount the resolved project root"),
    ]
    assert select_many_calls == [
        (
            "Select network profiles",
            [
                entrypoint_tui.Option(
                    "base",
                    "base",
                    hint="[shipped]",
                    description="(recommended) Base",
                ),
                entrypoint_tui.Option(
                    "local-only",
                    "local-only",
                    hint="[shipped]",
                    description="(default for local inference) Local only",
                ),
            ],
            ["base", "local-only"],
            [],
        )
    ]


def test_interactive_selection_tui_defaults_flags_and_summary(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    service = _FakeScaffoldService()
    root = tmp_path / "project"
    catalog = (tmp_path / "catalog").resolve()
    service.root = root
    service.templates = [_entry("templates", "base"), _entry("templates", "python")]
    service.matches = [TemplateMatch("python", "shipped", 10, ("pyproject.toml",))]
    service.template_descriptions = {"base": ("Base", ""), "python": ("Python", "")}
    service.recommended_profiles = ["base"]
    service.starter_profile_list = ["base", "local-only"]
    service.profiles = [_entry("profiles", "base"), _entry("profiles", "local-only")]
    service.profile_descriptions = {"base": "Base", "local-only": "Local only"}
    builds = _install_fake_service(monkeypatch, service)
    monkeypatch.setattr(entrypoint_tui, "raw_mode_supported", lambda: True)
    select_one_calls: list[tuple[str, list[entrypoint_tui.Option], object]] = []
    choices = iter(["python", "hosted", "managed-server", "host"])

    def select_one(
        title: str, options: Sequence[entrypoint_tui.Option], *, default: str | None = None
    ) -> str:
        select_one_calls.append((title, list(options), default))
        return next(choices)

    monkeypatch.setattr(entrypoint_tui, "select_one", select_one)
    select_many_calls: list[tuple[str, list[entrypoint_tui.Option], list[str], list[str]]] = []

    def select_many(
        title: str,
        options: Sequence[entrypoint_tui.Option],
        *,
        selected: Sequence[str] = (),
        locked: Sequence[str] = (),
    ) -> list[str]:
        select_many_calls.append((title, list(options), list(selected), list(locked)))
        return ["base", "local-only"]

    monkeypatch.setattr(entrypoint_tui, "select_many", select_many)
    selection = init_command._interactive_selection(
        tmp_path / "project",
        tmp_path / "catalog",
        template=None,
        extra_profiles=(),
        excluded_profiles=(),
        connection="managed-server",
        host_workspace=True,
        inference_mode="hosted",
    )
    assert selection == InitSelection(
        template="python",
        profiles=("base", "local-only"),
        connection="managed-server",
        host_workspace=True,
        inference_mode="hosted",
    )
    _assert_tui_selection_calls(select_one_calls, select_many_calls)
    assert len(builds) == 3
    assert [args for args, _ in builds] == [(catalog,), (catalog,), (catalog,)]
    assert service.events[-1] == (
        "validate_starter_profiles",
        ("base", "local-only"),
        root,
        "hosted",
    )
    assert capsys.readouterr().out == (
        "Detected template: python (matched: pyproject.toml)\n"
        "Selected init configuration:\n"
        "  template: python\n"
        "  inference: hosted\n"
        "  profiles: base, local-only\n"
        "  connection: managed-server\n"
        "  workspace mount: host\n"
    )


def test_init_parser_defaults_and_append_flags() -> None:
    parser = init_command._build_parser()
    defaults = parser.parse_args([])
    assert vars(defaults) == {
        "dir": ".",
        "name": None,
        "template": None,
        "profile": [],
        "without_profile": [],
        "inference": "local",
        "llm_endpoint": None,
        "list_templates": False,
        "list_profiles": False,
        "interactive": False,
        "connection": "desktop-ssh",
        "host_workspace": False,
    }
    parsed = parser.parse_args(
        [
            "--dir",
            "p",
            "--name",
            "demo",
            "--template",
            "base",
            "--profile",
            "git",
            "--profile",
            "docker",
            "--without-profile",
            "vscode",
            "--without-profile",
            "local-llm",
            "--inference",
            "hosted",
            "--llm-endpoint",
            "http://127.0.0.1:8080/v1",
            "--list-templates",
            "--list-profiles",
            "--interactive",
            "--connection",
            "managed-server",
            "--host-workspace",
        ]
    )
    assert parsed.profile == ["git", "docker"]
    assert parsed.without_profile == ["vscode", "local-llm"]
    assert parsed.interactive is True
    assert parsed.connection == "managed-server"


def test_init_main_lists_both_catalogs(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    project = tmp_path / "list-demo"
    project.mkdir()
    monkeypatch.chdir(project)
    assert init_command.main(["--dir", str(project), "--list-templates", "--list-profiles"]) == 0
    templates_text, profiles_text = capsys.readouterr().out.split("\n\n", 1)
    assert templates_text.startswith("Templates:")
    assert "python" in templates_text
    assert profiles_text.startswith("Profiles:")
    assert "local-only" in profiles_text
    assert not (project / ".sandbox").exists()


def _scaffold_result(tmp_path: Path) -> ScaffoldResult:
    return ScaffoldResult(
        project_root=tmp_path / "project",
        project_name="demo",
        template="base",
        profiles=("base", "local-only"),
        manifest=tmp_path / "project/.sandbox/sandbox.yaml",
        environment_file=tmp_path / "project/.sandbox/demo.sbxenv.yaml",
    )


def test_init_main_noninteractive_forwards_flags(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    catalog = tmp_path / "catalog"
    app = _FakeApp(catalog)
    service = _FakeScaffoldService()
    service.scaffold_result = _scaffold_result(tmp_path)
    monkeypatch.setattr(bootstrap, "current_app", lambda: app)
    builds = _install_fake_service(monkeypatch, service)
    assert (
        init_command.main(
            [
                "--dir",
                "project",
                "--name",
                "demo",
                "--template",
                "base",
                "--profile",
                "git",
                "--profile",
                "docker",
                "--without-profile",
                "vscode",
                "--inference",
                "hosted",
                "--llm-endpoint",
                "http://127.0.0.1:8080/v1",
                "--connection",
                "managed-server",
                "--host-workspace",
            ]
        )
        == 0
    )
    assert builds == [((catalog,), {"settings": app.settings})]
    assert service.scaffold_calls == [
        ScaffoldProjectRequest(
            project_root="project",
            name="demo",
            template="base",
            connection="managed-server",
            workspace_mount=WorkspaceMountMode.HOST,
            extra_profiles=["git", "docker"],
            excluded_profiles=["vscode"],
            inference_mode="hosted",
            local_endpoint="http://127.0.0.1:8080/v1",
        )
    ]
    assert capsys.readouterr().out.startswith(
        "Initialized project-owned sandbox config for demo in "
    )


def test_init_main_interactive_forwards_selection_and_requires_tty(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.delitem(sys.modules, "sandboxspec.scaffold", raising=False)
    catalog = tmp_path / "catalog"
    app = _FakeApp(catalog)
    service = _FakeScaffoldService()
    service.scaffold_result = _scaffold_result(tmp_path)
    monkeypatch.setattr(bootstrap, "current_app", lambda: app)
    _install_fake_service(monkeypatch, service)
    selection = InitSelection(
        template="python",
        profiles=("base", "local-only"),
        connection="managed-server",
        host_workspace=True,
        inference_mode="hosted",
    )
    selection_calls: list[tuple[object, ...]] = []

    def fake_selection(project_root: Path, catalog_root: Path, **kwargs: object) -> InitSelection:
        selection_calls.append((project_root, catalog_root, kwargs))
        return selection

    monkeypatch.setattr(init_command, "_interactive_selection", fake_selection)
    monkeypatch.setattr(init_command, "_interactive_available", lambda: True)
    assert (
        init_command.main(
            [
                "--dir",
                "project",
                "--interactive",
                "--inference",
                "hosted",
                "--llm-endpoint",
                "http://127.0.0.1:8080/v1",
            ]
        )
        == 0
    )
    assert selection_calls == [
        (
            Path("project"),
            catalog,
            {
                "template": None,
                "extra_profiles": [],
                "excluded_profiles": [],
                "connection": "desktop-ssh",
                "host_workspace": False,
                "inference_mode": "hosted",
            },
        )
    ]
    assert service.scaffold_calls == [
        ScaffoldProjectRequest(
            project_root="project",
            name=None,
            template="python",
            connection="managed-server",
            workspace_mount=WorkspaceMountMode.HOST,
            profiles=("base", "local-only"),
            inference_mode="hosted",
            local_endpoint="http://127.0.0.1:8080/v1",
        )
    ]
    capsys.readouterr()
    monkeypatch.setattr(init_command, "_interactive_available", lambda: False)
    with pytest.raises(Cancelled) as excinfo:
        init_command.main(["--dir", "project", "--interactive"])
    assert str(excinfo.value) == (
        "interactive mode requires a TTY; pass --template/--profile flags instead"
    )
    assert len(service.scaffold_calls) == 1


def _template_spec(name: str, *, recommended: Sequence[str] = ("base",)) -> SimpleNamespace:
    return SimpleNamespace(
        description=f"{name} template",
        extends=(),
        packages=SimpleNamespace(apt=()),
        checks=(),
        recipes=(),
        recommended_profiles=list(recommended),
        detect=None,
    )


class _RecordingCatalog:
    """Recording scaffold catalog port with ordered event output."""

    def __init__(self, events: list[str]) -> None:
        self.events = events
        self.templates = {
            "base": _template_spec("base", recommended=("base",)),
            "python": _template_spec("python", recommended=("base", "git")),
            "git": _template_spec("git", recommended=()),
            "local-only": _template_spec("local-only", recommended=()),
            "local-llm": _template_spec("local-llm", recommended=()),
        }
        self.profiles = {
            "base": SimpleNamespace(description="Base"),
            "git": SimpleNamespace(description="Git"),
            "local-only": SimpleNamespace(description="Local only"),
            "local-llm": SimpleNamespace(description="Local LLM"),
        }
        self.project_error: Exception | None = None
        self.project_spec = SimpleNamespace(
            name="demo",
            template="python",
            network=SimpleNamespace(profiles=("base", "local-only")),
            workspace=SimpleNamespace(mount="none"),
            inference=SimpleNamespace(
                mode="local-only",
                local=SimpleNamespace(endpoint=DEFAULT_LLM_ENDPOINT_TEMPLATE),
            ),
        )
        self.layer_exists = True

    def list_named(self, kind: str, project_root: str | Path | None = None) -> list[CatalogEntry]:
        self.events.append(f"catalog.list_named:{kind}")
        source = self.templates if kind == "templates" else self.profiles
        return [
            CatalogEntry(kind, name, Path(f"/catalog/{kind}/{name}.yaml"), "shipped")
            for name in sorted(source)
        ]

    def template(self, reference: str, project_root: str | Path | None = None) -> SimpleNamespace:
        self.events.append(f"catalog.template:{reference}")
        if reference not in self.templates:
            raise ConfigError(f"template not found: {reference}")
        return self.templates[reference]

    def profile(self, reference: str, project_root: str | Path | None = None) -> SimpleNamespace:
        self.events.append(f"catalog.profile:{reference}")
        if reference not in self.profiles:
            raise ConfigError(f"profile not found: {reference}")
        return self.profiles[reference]

    def resolve_named_config(
        self,
        kind: str,
        name: str,
        *,
        project_root: str | Path | None = None,
    ) -> Path:
        self.events.append(f"catalog.resolve:{kind}:{name}")
        source = self.templates if kind == "templates" else self.profiles
        if name not in source:
            singular = kind[:-1]
            raise ConfigError(f"{singular} not found: {name}")
        return Path(f"/catalog/{kind}/{name}.yaml")

    def catalog_reference_exists(
        self,
        relative: str,
        *,
        allowed_suffixes: tuple[str, ...] | None = None,
    ) -> bool:
        self.events.append(f"catalog.reference:{relative}")
        return self.layer_exists

    def project(
        self, name: str | None = None, project_root: str | Path | None = None
    ) -> SimpleNamespace:
        self.events.append("catalog.project")
        if self.project_error is not None:
            raise self.project_error
        return self.project_spec


class _RecordingFiles:
    """Recording workspace files port with ordered event output."""

    def __init__(
        self,
        events: list[str],
        root: Path,
        *,
        directory: bool = True,
        unsafe: bool = False,
    ) -> None:
        self.events = events
        self.root = root.resolve()
        self.directory = directory
        self.unsafe = unsafe
        self.existing: set[Path] = set()
        self.written: list[tuple[tuple[object, ...], dict[str, object]]] = []
        self.removed: list[list[Path]] = []
        self.write_error: Exception | None = None
        self.matched_patterns: tuple[str, ...] = ()

    def resolve_project_root(self, directory: str | Path) -> Path:
        self.events.append("files.resolve_project_root")
        return self.root

    def is_directory(self, path: str | Path) -> bool:
        self.events.append("files.is_directory")
        return self.directory

    def is_unsafe_host_workspace_root(self, root: str | Path) -> bool:
        self.events.append("files.is_unsafe_host_workspace_root")
        return self.unsafe

    def path_exists(self, path: str | Path) -> bool:
        self.events.append(f"files.path_exists:{Path(path).name}")
        return Path(path) in self.existing

    def workspace_config_dir(self, project_root: str | Path) -> Path:
        self.events.append("files.workspace_config_dir")
        return Path(project_root) / ".sandbox"

    def workspace_manifest_path(self, project_root: str | Path) -> Path:
        self.events.append("files.workspace_manifest_path")
        return Path(project_root) / ".sandbox/sandbox.yaml"

    def match_patterns(self, project_root: str | Path, patterns: Sequence[str]) -> tuple[str, ...]:
        self.events.append("files.match_patterns")
        return self.matched_patterns

    def write_scaffold_files(self, request: ScaffoldFileWriteRequest) -> list[Path]:
        self.events.append("files.write_scaffold_files")
        self.written.append(
            (
                (
                    request.config_dir,
                    request.manifest_path,
                    request.environment_path,
                ),
                {
                    "environment_data": dict(request.environment_data),
                    "manifest_data": dict(request.manifest_data),
                },
            )
        )
        if self.write_error is not None:
            raise self.write_error
        return [Path(request.environment_path), Path(request.manifest_path)]

    def remove_created(self, paths: Sequence[str | Path]) -> None:
        self.events.append("files.remove_created")
        self.removed.append([Path(path) for path in paths])


def _staged_service(
    tmp_path: Path, *, directory: bool = True, unsafe: bool = False
) -> tuple[ScaffoldProjectService, _RecordingCatalog, _RecordingFiles, list[str]]:
    events: list[str] = []
    catalog = _RecordingCatalog(events)
    files = _RecordingFiles(events, tmp_path / "project", directory=directory, unsafe=unsafe)
    service = ScaffoldProjectService(
        ScaffoldProjectPorts(catalog=catalog, files=files),
        catalog_root=tmp_path / "catalog",
    )
    return service, catalog, files, events


def test_scaffold_project_staged_call_order_and_result(tmp_path: Path) -> None:
    service, _catalog, files, events = _staged_service(tmp_path)
    result = service.scaffold_project(
        ScaffoldProjectRequest(
            project_root=tmp_path / "project",
            name="demo",
            template="python",
            profiles=["base", "local-only"],
        )
    )
    assert events == [
        "files.resolve_project_root",
        "files.is_directory",
        "files.workspace_manifest_path",
        "files.path_exists:sandbox.yaml",
        "catalog.template:python",
        "catalog.resolve:profiles:base",
        "catalog.resolve:profiles:local-only",
        "catalog.resolve:profiles:base",
        "catalog.resolve:profiles:local-only",
        "catalog.reference:environments/python.sbxenv.yaml",
        "files.workspace_config_dir",
        "files.path_exists:demo.sbxenv.yaml",
        "files.write_scaffold_files",
        "catalog.project",
    ]
    assert result == ScaffoldResult(
        project_root=files.root,
        project_name="demo",
        template="python",
        profiles=("base", "local-only"),
        manifest=files.root / ".sandbox/sandbox.yaml",
        environment_file=files.root / ".sandbox/demo.sbxenv.yaml",
        workspace_mount="none",
        inference_mode="local-only",
        local_endpoint=DEFAULT_LLM_ENDPOINT_TEMPLATE,
    )
    written_args, written_kwargs = files.written[0]
    assert written_args == (
        files.root / ".sandbox",
        files.root / ".sandbox/sandbox.yaml",
        files.root / ".sandbox/demo.sbxenv.yaml",
    )
    assert written_kwargs["environment_data"] == {
        "schemaVersion": "1",
        "name": "demo",
        "agent": "opencode",
        "env": {"LLM_ENDPOINT": DEFAULT_LOCAL_ENDPOINT},
    }
    manifest_data = written_kwargs["manifest_data"]
    assert isinstance(manifest_data, dict)
    assert manifest_data["template"] == "python"


def test_scaffold_project_detection_path_before_profiles(tmp_path: Path) -> None:
    service, catalog, files, events = _staged_service(tmp_path)
    catalog.templates["python"].detect = SimpleNamespace(files=("pyproject.toml",), priority=10)
    files.matched_patterns = ("pyproject.toml",)
    result = service.scaffold_project(
        ScaffoldProjectRequest(project_root=tmp_path / "project", name="demo", template=None)
    )
    assert result.template == "python"
    assert events[:11] == [
        "files.resolve_project_root",
        "files.is_directory",
        "files.workspace_manifest_path",
        "files.path_exists:sandbox.yaml",
        "files.resolve_project_root",
        "files.resolve_project_root",
        "catalog.list_named:templates",
        "catalog.template:base",
        "catalog.template:git",
        "catalog.template:local-llm",
        "catalog.template:local-only",
    ]


def test_scaffold_project_missing_directory_precedes_unsafe_check(tmp_path: Path) -> None:
    service, _catalog, _files, events = _staged_service(tmp_path, directory=False, unsafe=True)
    with pytest.raises(ConfigError, match="project directory does not exist"):
        service.scaffold_project(
            ScaffoldProjectRequest(
                project_root=tmp_path / "project",
                template="base",
                workspace_mount=WorkspaceMountMode.HOST,
            )
        )
    assert events == ["files.resolve_project_root", "files.is_directory"]


def test_scaffold_project_host_workspace_checks_safety_before_manifest(tmp_path: Path) -> None:
    service, _catalog, _files, events = _staged_service(tmp_path, unsafe=True)
    with pytest.raises(ConfigError) as excinfo:
        service.scaffold_project(
            ScaffoldProjectRequest(
                project_root=tmp_path / "project",
                template="base",
                workspace_mount=WorkspaceMountMode.HOST,
            )
        )
    assert str(excinfo.value) == (
        "host workspace may not mount the filesystem root or home directory"
    )
    assert events == [
        "files.resolve_project_root",
        "files.is_directory",
        "files.is_unsafe_host_workspace_root",
    ]


def test_scaffold_project_rejects_profile_flag_conflict_before_io(tmp_path: Path) -> None:
    service, _catalog, _files, events = _staged_service(tmp_path)
    with pytest.raises(ConfigError) as excinfo:
        service.scaffold_project(
            ScaffoldProjectRequest(
                project_root=tmp_path / "project",
                template="base",
                profiles=["base"],
                extra_profiles=("git",),
            )
        )
    assert str(excinfo.value) == (
        "profiles may not be combined with extra_profiles or excluded_profiles"
    )
    assert events == []


def test_scaffold_project_existing_manifest_precedes_validation(tmp_path: Path) -> None:
    service, _catalog, files, events = _staged_service(tmp_path)
    manifest = files.root / ".sandbox/sandbox.yaml"
    files.existing.add(manifest)
    with pytest.raises(ConflictError) as excinfo:
        service.scaffold_project(
            ScaffoldProjectRequest(
                project_root=tmp_path / "project", name="Bad Name!", template="Bad Template"
            )
        )
    assert str(excinfo.value) == f"workspace is already initialized: {manifest}"
    assert events == [
        "files.resolve_project_root",
        "files.is_directory",
        "files.workspace_manifest_path",
        "files.path_exists:sandbox.yaml",
    ]


def test_scaffold_project_invalid_name_precedes_template_detection(tmp_path: Path) -> None:
    service, _catalog, _files, events = _staged_service(tmp_path)
    with pytest.raises(ConfigError, match=r"project\.name does not match"):
        service.scaffold_project(
            ScaffoldProjectRequest(
                project_root=tmp_path / "project", name="Bad Name!", template=None
            )
        )
    assert events == [
        "files.resolve_project_root",
        "files.is_directory",
        "files.workspace_manifest_path",
        "files.path_exists:sandbox.yaml",
    ]


def test_scaffold_project_invalid_template_name_precedes_chain_load(tmp_path: Path) -> None:
    service, _catalog, _files, events = _staged_service(tmp_path)
    with pytest.raises(ConfigError) as excinfo:
        service.scaffold_project(
            ScaffoldProjectRequest(
                project_root=tmp_path / "project", name="demo", template="Bad Template"
            )
        )
    assert str(excinfo.value) == "invalid template name: 'Bad Template'"
    assert events == [
        "files.resolve_project_root",
        "files.is_directory",
        "files.workspace_manifest_path",
        "files.path_exists:sandbox.yaml",
    ]


def test_scaffold_project_manifest_validation_precedes_environment_conflict(
    tmp_path: Path,
) -> None:
    service, _catalog, files, events = _staged_service(tmp_path)
    files.existing.add(files.root / ".sandbox/demo.sbxenv.yaml")
    with pytest.raises(ConfigError) as excinfo:
        service.scaffold_project(
            ScaffoldProjectRequest(
                project_root=tmp_path / "project",
                name="demo",
                template="python",
                profiles=["base", "local-llm"],
                inference_mode="hosted",
            )
        )
    assert str(excinfo.value) == "profile 'local-llm' requires --llm-endpoint in hosted mode"
    assert "files.workspace_config_dir" not in events
    assert "files.write_scaffold_files" not in events


def test_scaffold_project_environment_conflict_stops_before_writes(tmp_path: Path) -> None:
    service, _catalog, files, events = _staged_service(tmp_path)
    environment_path = files.root / ".sandbox/demo.sbxenv.yaml"
    files.existing.add(environment_path)
    with pytest.raises(ConflictError) as excinfo:
        service.scaffold_project(
            ScaffoldProjectRequest(
                project_root=tmp_path / "project",
                name="demo",
                template="python",
                profiles=["base", "local-only"],
            )
        )
    assert str(excinfo.value) == f"project environment layer already exists: {environment_path}"
    assert events[-3:] == [
        "catalog.reference:environments/python.sbxenv.yaml",
        "files.workspace_config_dir",
        "files.path_exists:demo.sbxenv.yaml",
    ]
    assert files.written == []


def test_scaffold_project_removes_created_files_when_project_load_fails(
    tmp_path: Path,
) -> None:
    service, catalog, files, _events = _staged_service(tmp_path)
    catalog.project_error = ConfigError("invalid composition")
    with pytest.raises(ConfigError, match="invalid composition"):
        service.scaffold_project(
            ScaffoldProjectRequest(
                project_root=tmp_path / "project",
                name="demo",
                template="python",
                profiles=["base", "local-only"],
            )
        )
    assert files.removed == [
        [
            files.root / ".sandbox/demo.sbxenv.yaml",
            files.root / ".sandbox/sandbox.yaml",
        ]
    ]


def test_scaffold_project_skips_cleanup_when_write_fails(tmp_path: Path) -> None:
    service, _catalog, files, events = _staged_service(tmp_path)
    files.write_error = OSError("disk full")
    with pytest.raises(OSError, match="disk full"):
        service.scaffold_project(
            ScaffoldProjectRequest(
                project_root=tmp_path / "project",
                name="demo",
                template="python",
                profiles=["base", "local-only"],
            )
        )
    assert files.removed == []
    assert events[-1] == "files.write_scaffold_files"


def test_scaffold_project_result_maps_hosted_loaded_spec(tmp_path: Path) -> None:
    service, catalog, files, _events = _staged_service(tmp_path)
    catalog.project_spec = SimpleNamespace(
        name="hosted-demo",
        template="base",
        network=SimpleNamespace(profiles=("base",)),
        workspace=SimpleNamespace(mount="host"),
        inference=SimpleNamespace(mode="hosted", local=None),
    )
    result = service.scaffold_project(
        ScaffoldProjectRequest(
            project_root=tmp_path / "project",
            name="hosted-demo",
            template="base",
            profiles=["base"],
            inference_mode="hosted",
            workspace_mount=WorkspaceMountMode.HOST,
        )
    )
    assert result.project_name == "hosted-demo"
    assert result.template == "base"
    assert result.profiles == ("base",)
    assert result.workspace_mount == "host"
    assert result.inference_mode == "hosted"
    assert result.local_endpoint is None
    assert result.manifest == files.root / ".sandbox/sandbox.yaml"
    assert result.environment_file == files.root / ".sandbox/hosted-demo.sbxenv.yaml"


def test_inference_block_helpers_preserve_local_and_hosted_shapes() -> None:
    local_block, local_files = scaffold_domain.build_inference_block(
        ["base", "local-only"], inference_mode="local-only"
    )
    assert list(local_block) == ["mode", "allow_hosted_data_transfer", "local"]
    assert local_block == {
        "mode": "local-only",
        "allow_hosted_data_transfer": False,
        "local": {"endpoint": DEFAULT_LLM_ENDPOINT_TEMPLATE, "model_id": None},
    }
    assert list(local_block["local"]) == ["endpoint", "model_id"]
    assert local_files == [
        "catalog:opencode/base.json",
        "catalog:opencode/local.json",
    ]
    llm_default, _ = scaffold_domain.build_inference_block(
        ["local-llm"], inference_mode="local-only"
    )
    assert llm_default["local"] == {
        "endpoint": DEFAULT_LLM_ENDPOINT_TEMPLATE,
        "model_id": None,
    }
    explicit_block, _ = scaffold_domain.build_inference_block(
        ["local-llm"],
        inference_mode="local-only",
        local_endpoint="http://192.0.2.10:8080/v1",
    )
    assert explicit_block["local"] == {
        "endpoint": "http://192.0.2.10:8080/v1",
        "model_id": None,
    }
    templated_block, _ = scaffold_domain.build_inference_block(
        [], inference_mode="local-only", local_endpoint="${LLM_ENDPOINT}"
    )
    assert templated_block["local"] == {
        "endpoint": "${LLM_ENDPOINT}",
        "model_id": None,
    }
    hosted_block, hosted_files = scaffold_domain.build_inference_block(
        ["base"], inference_mode="hosted"
    )
    assert list(hosted_block) == ["mode", "allow_hosted_data_transfer"]
    assert hosted_block == {"mode": "hosted", "allow_hosted_data_transfer": True}
    assert hosted_files == ["catalog:opencode/base.json"]
    hosted_with_local, _ = scaffold_domain.build_inference_block(
        ["local-llm"],
        inference_mode="hosted",
        local_endpoint="http://192.0.2.10:8080/v1",
    )
    assert list(hosted_with_local) == ["mode", "allow_hosted_data_transfer", "local"]
    assert hosted_with_local["local"] == {
        "endpoint": "http://192.0.2.10:8080/v1",
        "model_id": None,
    }


def test_inference_block_helpers_preserve_validation_errors() -> None:
    with pytest.raises(ConfigError) as excinfo:
        scaffold_domain.build_inference_block(["base"], inference_mode="cloud")
    assert str(excinfo.value) == "inference mode must be local-only or hosted"
    with pytest.raises(ConfigError) as excinfo:
        scaffold_domain.build_inference_block(["local-llm"], inference_mode="hosted")
    assert str(excinfo.value) == "profile 'local-llm' requires --llm-endpoint in hosted mode"
    with pytest.raises(ConfigError, match="must be an absolute http"):
        scaffold_domain.build_inference_block(
            [], inference_mode="local-only", local_endpoint="not-a-url"
        )
    with pytest.raises(ConfigError, match="must be an absolute http"):
        scaffold_domain.build_inference_block(
            ["base"], inference_mode="hosted", local_endpoint="not-a-url"
        )
