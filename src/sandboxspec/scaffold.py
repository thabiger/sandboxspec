"""Scaffold project-owned sandbox configuration from the catalog blueprint."""

from __future__ import annotations

import argparse
import re
import sys
from collections.abc import Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

import yaml

from sandboxspec import cli, config, tui
from sandboxspec.adapters.catalog_repository import (
    CatalogRepository,
    workspace_config_dir,
    workspace_manifest_path,
)
from sandboxspec.domain import values, variables
from sandboxspec.domain.catalog import CatalogEntry
from sandboxspec.domain.errors import Cancelled, ConfigError, ConflictError
from sandboxspec.domain.templates import load_template_chain

_LOCAL_DEFAULT_PROFILES = ("local-llm", "local-only")
DEFAULT_LOCAL_ENDPOINT = "http://127.0.0.1:11434/v1"


def _repository(catalog_root: str | Path) -> CatalogRepository:
    return CatalogRepository(catalog_root, settings=config.current_settings())


@dataclass(frozen=True)
class ScaffoldResult:
    """Files created by project-owned sandbox scaffolding."""

    project_root: Path
    project_name: str
    template: str
    profiles: tuple[str, ...]
    manifest: Path
    environment_file: Path
    workspace_mount: str = "none"
    inference_mode: str = "local-only"
    local_endpoint: str | None = None


@dataclass(frozen=True)
class TemplateMatch:
    """A template whose detection patterns matched the project."""

    name: str
    source: str
    priority: int
    matched: tuple[str, ...]


@dataclass(frozen=True)
class _InitSelection:
    """Selections gathered by the interactive init helper."""

    template: str
    profiles: tuple[str, ...]
    connection: str
    host_workspace: bool
    inference_mode: str = "local-only"


def derive_project_name(directory: str | Path) -> str:
    """Derive a valid project name from a directory name."""
    raw = Path(directory).resolve().name.lower()
    name = re.sub(r"[^a-z0-9-]+", "-", raw)
    name = re.sub(r"-{2,}", "-", name).strip("-")
    if not name:
        raise ConfigError("cannot derive a project name from this directory; pass --name")
    try:
        return values.validate_project_name(name[:48].strip("-"))
    except ConfigError as exc:
        raise ConfigError(f"cannot derive a valid project name from {raw!r}; pass --name") from exc


def _pattern_matches(project_root: Path, pattern: str) -> bool:
    root = project_root.resolve()
    try:
        for candidate in root.glob(pattern):
            if not candidate.is_file():
                continue
            try:
                resolved = candidate.resolve()
            except OSError:
                continue
            if resolved.is_relative_to(root):
                return True
    except (OSError, ValueError):
        return False
    return False


def match_templates(project_root: str | Path, catalog_root: str | Path) -> list[TemplateMatch]:
    """Return catalog templates whose detect patterns match the project."""
    root = Path(project_root).resolve()
    catalog = Path(catalog_root)
    repository = _repository(catalog)
    matches: list[TemplateMatch] = []
    for entry in repository.list_named("templates", project_root=root):
        template = repository.template(entry.name, project_root=root)
        detect = template.detect
        if detect is None:
            continue
        matched = tuple(pattern for pattern in detect.files if _pattern_matches(root, pattern))
        if matched:
            matches.append(
                TemplateMatch(
                    name=entry.name,
                    source=entry.source,
                    priority=detect.priority,
                    matched=matched,
                )
            )
    return sorted(matches, key=lambda item: (-item.priority, item.name))


def detect_template(project_root: str | Path, catalog_root: str | Path) -> str:
    """Select a catalog template from declarative detect patterns."""
    root = Path(project_root)
    catalog = Path(catalog_root)
    repository = _repository(catalog)
    matches = match_templates(root, catalog)
    if not matches:
        entries = repository.list_named("templates", project_root=root)
        if not any(entry.name == "base" for entry in entries):
            raise ConfigError(
                f"catalog has no usable starter template under {catalog / 'config/templates'}"
            )
        repository.resolve_named_config("templates", "base", project_root=root)
        return "base"
    top_priority = matches[0].priority
    top = [item for item in matches if item.priority == top_priority]
    if len(top) == 1:
        return top[0].name
    described = ", ".join(f"{item.name} ({', '.join(item.matched)})" for item in top)
    raise ConfigError(
        f"multiple templates match this project: {described}; pass --template NAME or "
        "use --interactive"
    )


def _template_description(catalog: Path, name: str, project_root: Path | None) -> tuple[str, str]:
    template = _repository(catalog).template(name, project_root=project_root)
    description = template.description
    detect = template.detect
    if detect is None:
        return description, ""
    patterns = ", ".join(detect.files)
    return description, f" (detects: {patterns}; priority {detect.priority})"


def format_template_list(catalog_root: str | Path, project_root: str | Path | None = None) -> str:
    """Render effective templates with provenance and detection metadata."""
    catalog = Path(catalog_root)
    root = None if project_root is None else Path(project_root)
    entries = _repository(catalog).list_named("templates", project_root=root)
    lines = ["Templates:"]
    if not entries:
        lines.append("  (none)")
        return "\n".join(lines)
    for entry in entries:
        prefix = f"  {entry.name:<12} [{entry.source}]"
        if entry.replaces:
            prefix += f" (replaces {entry.replaces})"
        try:
            description, detect_text = _template_description(catalog, entry.name, root)
        except ConfigError as exc:
            lines.append(f"{prefix} [invalid: {exc}]")
            continue
        text = prefix
        if description:
            text += f"  {description}"
        text += detect_text
        lines.append(text)
    return "\n".join(lines)


def format_profile_list(catalog_root: str | Path, project_root: str | Path | None = None) -> str:
    """Render effective profiles with provenance and descriptions."""
    catalog = Path(catalog_root)
    root = None if project_root is None else Path(project_root)
    entries = _repository(catalog).list_named("profiles", project_root=root)
    lines = ["Profiles:"]
    if not entries:
        lines.append("  (none)")
        return "\n".join(lines)
    for entry in entries:
        prefix = f"  {entry.name:<12} [{entry.source}]"
        if entry.replaces:
            prefix += f" (replaces {entry.replaces})"
        if entry.name in _LOCAL_DEFAULT_PROFILES:
            prefix += " (default for local inference)"
        try:
            description = _repository(catalog).profile(entry.name, project_root=root).description
        except ConfigError as exc:
            lines.append(f"{prefix} [invalid: {exc}]")
            continue
        lines.append(f"{prefix}  {description}".rstrip())
    return "\n".join(lines)


def starter_profiles(
    catalog_root: str | Path,
    template_name: str,
    *,
    project_root: str | Path | None = None,
    extra_profiles: Sequence[str] = (),
    excluded_profiles: Sequence[str] = (),
    inference_mode: str = "local-only",
) -> list[str]:
    """Return the reviewed starter profile set for a template and inference mode."""
    root = Path(catalog_root)
    if inference_mode not in {"local-only", "hosted"}:
        raise ConfigError("inference mode must be local-only or hosted")
    chain = load_template_chain(_repository(root), template_name, project_root=project_root)
    profiles = list(chain.recommended_profiles)
    excluded = set(excluded_profiles)
    for name in excluded_profiles:
        if name not in profiles and name not in _LOCAL_DEFAULT_PROFILES:
            raise ConfigError(f"profile {name!r} is not recommended by template {template_name!r}")
        profiles = [item for item in profiles if item != name]
    for name in extra_profiles:
        if name not in profiles:
            profiles.append(name)
    if inference_mode == "local-only":
        for name in _LOCAL_DEFAULT_PROFILES:
            if name not in excluded and name not in profiles:
                profiles.append(name)
    if inference_mode == "local-only" and "local-only" not in profiles:
        raise ConfigError(
            "local-only inference requires the 'local-only' profile; "
            "use --inference hosted for external providers"
        )
    for name in profiles:
        _repository(root).resolve_named_config("profiles", name, project_root=project_root)
    return profiles


def validate_starter_profiles(
    catalog_root: str | Path,
    profiles: Sequence[str],
    *,
    project_root: str | Path | None = None,
    inference_mode: str = "local-only",
) -> list[str]:
    """Validate an explicit starter profile selection for the chosen inference mode."""
    root = Path(catalog_root)
    if inference_mode not in {"local-only", "hosted"}:
        raise ConfigError("inference mode must be local-only or hosted")
    ordered: list[str] = []
    for name in profiles:
        if name not in ordered:
            ordered.append(name)
    if not ordered:
        raise ConfigError("starter profile selection may not be empty")
    if inference_mode == "local-only" and "local-only" not in ordered:
        raise ConfigError(
            "local-only inference requires the 'local-only' profile; "
            "use --inference hosted for external providers"
        )
    for name in ordered:
        _repository(root).resolve_named_config("profiles", name, project_root=project_root)
    return ordered


def starter_manifest(
    catalog_root: str | Path,
    *,
    name: str,
    template: str,
    connection: str = "desktop-ssh",
    host_workspace: bool = False,
    project_root: str | Path | None = None,
    profiles: Sequence[str] | None = None,
    inference_mode: str = "local-only",
    local_endpoint: str | None = None,
) -> dict[str, Any]:
    """Build the project-owned composition manifest for a starter."""
    if connection not in {"desktop-ssh", "managed-server"}:
        raise ConfigError("connection must be desktop-ssh or managed-server")
    if inference_mode not in {"local-only", "hosted"}:
        raise ConfigError("inference mode must be local-only or hosted")
    root = Path(catalog_root)
    if profiles is None:
        selected_profiles = starter_profiles(
            root,
            template,
            project_root=project_root,
            inference_mode=inference_mode,
        )
    else:
        selected_profiles = validate_starter_profiles(
            root,
            profiles,
            project_root=project_root,
            inference_mode=inference_mode,
        )
    if inference_mode == "hosted" and "local-llm" in selected_profiles and local_endpoint is None:
        raise ConfigError("profile 'local-llm' requires --endpoint in hosted mode")
    if inference_mode == "local-only":
        endpoint = local_endpoint if local_endpoint is not None else DEFAULT_LOCAL_ENDPOINT
        if "${" in endpoint:
            variables.validate_template(endpoint, "project.inference.local.endpoint")
        else:
            values.normalize_inference_endpoint(
                endpoint, "project.inference.local.endpoint", parse_url=urlparse
            )
        inference_block: dict[str, Any] = {
            "mode": "local-only",
            "allow_hosted_data_transfer": False,
            "local": {"endpoint": endpoint, "model_id": None},
        }
        opencode_files = ["catalog:opencode/base.json", "catalog:opencode/local.json"]
    else:
        inference_block = {
            "mode": "hosted",
            "allow_hosted_data_transfer": True,
        }
        if local_endpoint is not None:
            if "${" in local_endpoint:
                variables.validate_template(local_endpoint, "project.inference.local.endpoint")
            else:
                values.normalize_inference_endpoint(
                    local_endpoint, "project.inference.local.endpoint", parse_url=urlparse
                )
            inference_block["local"] = {"endpoint": local_endpoint, "model_id": None}
        opencode_files = ["catalog:opencode/base.json"]
    environment_files = ["catalog:environments/base.sbxenv.yaml"]
    template_layer = f"environments/{template}.sbxenv.yaml"
    if template != "base" and _repository(root).catalog_reference_exists(
        template_layer,
        allowed_suffixes=(".yaml", ".yml"),
    ):
        environment_files.append(f"catalog:{template_layer}")
    environment_files.append(f"{name}.sbxenv.yaml")
    workspace = (
        {"mount": "host", "git": {"mode": "existing"}}
        if host_workspace
        else {
            "directory": f"/home/agent/workspace/{name}",
            "git": {"mode": "init", "branch": "main"},
        }
    )
    return {
        "schema_version": 1,
        "name": name,
        "environment": {"files": environment_files},
        "template": template,
        "network": {
            "profiles": selected_profiles,
            "additional_profiles": [],
            "allow": [],
            "deny": [],
        },
        "workspace": workspace,
        "opencode": {
            "files": opencode_files,
            "connection": connection,
        },
        "inference": inference_block,
        "secrets": {"references": []},
        "backup": {"sessions": True, "databases": []},
    }


def _starter_environment(name: str, *, host_workspace: bool = False) -> dict[str, Any]:
    data: dict[str, Any] = {"schemaVersion": "1", "name": name, "agent": "opencode"}
    if host_workspace:
        data["workspace"] = ".."
    return data


def scaffold_project(
    project_root: str | Path,
    *,
    catalog_root: str | Path,
    name: str | None = None,
    template: str | None = None,
    connection: str = "desktop-ssh",
    host_workspace: bool = False,
    extra_profiles: Sequence[str] = (),
    excluded_profiles: Sequence[str] = (),
    profiles: Sequence[str] | None = None,
    inference_mode: str = "local-only",
    local_endpoint: str | None = None,
) -> ScaffoldResult:
    """Create reviewed project-owned sandbox configuration without overwriting.

    Writes ``.sandbox/sandbox.yaml`` and the project native environment layer
    into an existing project directory, then validates the new composition
    against the catalog. ``host_workspace`` scaffolds a reviewed host-mounted
    workspace contract for the resolved project root instead of the default
    mountless guest workspace.
    """
    if profiles is not None and (extra_profiles or excluded_profiles):
        raise ConfigError("profiles may not be combined with extra_profiles or excluded_profiles")
    root = Path(project_root).expanduser().resolve()
    catalog = Path(catalog_root).resolve()
    if not root.is_dir():
        raise ConfigError(f"project directory does not exist: {root}")
    if host_workspace and root in {Path("/"), Path.home().resolve()}:
        raise ConfigError("host workspace may not mount the filesystem root or home directory")
    manifest_path = workspace_manifest_path(root)
    if manifest_path.exists():
        raise ConflictError(f"workspace is already initialized: {manifest_path}")
    project_name = values.validate_project_name(
        name if name is not None else derive_project_name(root)
    )
    template_name = template if template is not None else detect_template(root, catalog)
    if not values.PROFILE_NAME_RE.fullmatch(template_name):
        raise ConfigError(f"invalid template name: {template_name!r}")
    load_template_chain(_repository(catalog), template_name, project_root=root)
    if profiles is not None:
        final_profiles = validate_starter_profiles(
            catalog,
            profiles,
            project_root=root,
            inference_mode=inference_mode,
        )
    else:
        final_profiles = starter_profiles(
            catalog,
            template_name,
            project_root=root,
            extra_profiles=extra_profiles,
            excluded_profiles=excluded_profiles,
            inference_mode=inference_mode,
        )
    manifest = starter_manifest(
        catalog,
        name=project_name,
        template=template_name,
        connection=connection,
        host_workspace=host_workspace,
        project_root=root,
        profiles=final_profiles,
        inference_mode=inference_mode,
        local_endpoint=local_endpoint,
    )
    environment_path = workspace_config_dir(root) / f"{project_name}.sbxenv.yaml"
    if environment_path.exists():
        raise ConflictError(f"project environment layer already exists: {environment_path}")
    created: list[Path] = []
    config_dir = workspace_config_dir(root)
    config_dir.mkdir(parents=True, exist_ok=True, mode=0o755)
    try:
        with environment_path.open("x", encoding="utf-8") as handle:
            environment_data = _starter_environment(project_name, host_workspace=host_workspace)
            handle.write(yaml.safe_dump(environment_data, sort_keys=False))
        created.append(environment_path)
        with manifest_path.open("x", encoding="utf-8") as handle:
            handle.write(
                "# Project-owned sandbox composition; reviewed catalog layers are\n"
                "# referenced with catalog: prefixes and local files live beside this manifest.\n"
            )
            handle.write(yaml.safe_dump(manifest, sort_keys=False))
        created.append(manifest_path)
        loaded = _repository(catalog).project(None, project_root=root)
    except Exception:
        for path in reversed(created):
            path.unlink(missing_ok=True)
        raise
    return ScaffoldResult(
        project_root=root,
        project_name=loaded.name,
        template=loaded.template,
        profiles=loaded.network.profiles,
        manifest=manifest_path,
        environment_file=environment_path,
        workspace_mount=loaded.workspace.mount,
        inference_mode=loaded.inference.mode,
        local_endpoint=(
            loaded.inference.local.endpoint if loaded.inference.local is not None else None
        ),
    )


def format_scaffold(result: ScaffoldResult) -> str:
    """Render the created scaffold files and next steps."""
    lines = [
        f"Initialized project-owned sandbox config for {result.project_name} in "
        f"{result.project_root}",
        f"  template: {result.template}",
        "  profiles: " + ", ".join(result.profiles),
        f"  inference: {result.inference_mode}"
        + (f" ({result.local_endpoint})" if result.local_endpoint else ""),
        f"  workspace mount: {result.workspace_mount}",
        f"  created: {result.manifest}",
        f"  created: {result.environment_file}",
        "",
        "Next steps from the project directory:",
        "  sandboxspec plan       # review the provisioning plan",
        "  sandboxspec provision  # after reviewing the plan and confirming",
    ]
    return "\n".join(lines)


def _interactive_available() -> bool:
    return sys.stdin.isatty()


def _read_prompt(prompt: str) -> str:
    try:
        return input(prompt).strip()
    except EOFError as exc:
        raise Cancelled("interactive input ended before selection completed") from exc


def _prompt_choice(label: str, choices: Sequence[str], default: str) -> str:
    while True:
        answer = _read_prompt(f"{label} ({'/'.join(choices)}) [default: {default}]: ")
        if not answer:
            return default
        if answer in choices:
            return answer
        print(f"Choose one of: {', '.join(choices)}")


def _select_choice(label: str, options: Sequence[tui.Option], default: str) -> str:
    if tui.raw_mode_supported():
        return tui.select_one(label, options, default=default)
    choices = tuple(option.value for option in options)
    return _prompt_choice(label, choices, default)


def _template_options(
    catalog: Path, entries: Sequence[CatalogEntry], root: Path
) -> list[tui.Option]:
    options: list[tui.Option] = []
    for entry in entries:
        hint = f"[{entry.source}]"
        try:
            description, detect_text = _template_description(catalog, entry.name, root)
        except ConfigError as exc:
            options.append(
                tui.Option(
                    value=entry.name,
                    label=entry.name,
                    hint=hint,
                    description=f"[invalid: {exc}]",
                    disabled=True,
                )
            )
            continue
        options.append(
            tui.Option(
                value=entry.name,
                label=entry.name,
                hint=hint,
                description=description,
                detail=detect_text.strip(),
            )
        )
    return options


def _profile_options(
    catalog: Path,
    entries: Sequence[CatalogEntry],
    root: Path,
    recommended: set[str],
) -> list[tui.Option]:
    options: list[tui.Option] = []
    for entry in entries:
        hint = f"[{entry.source}]"
        try:
            description = _repository(catalog).profile(entry.name, project_root=root).description
        except ConfigError as exc:
            options.append(
                tui.Option(
                    value=entry.name,
                    label=entry.name,
                    hint=hint,
                    description=f"[invalid: {exc}]",
                    disabled=True,
                )
            )
            continue
        tags: list[str] = []
        if entry.name in _LOCAL_DEFAULT_PROFILES:
            tags.append("(default for local inference)")
        elif entry.name in recommended:
            tags.append("(recommended)")
        text = " ".join([*tags, description]).strip()
        options.append(
            tui.Option(
                value=entry.name,
                label=entry.name,
                hint=hint,
                description=text,
            )
        )
    return options


def _interactive_selection(
    project_root: Path,
    catalog_root: Path,
    *,
    template: str | None,
    extra_profiles: Sequence[str],
    excluded_profiles: Sequence[str],
    connection: str,
    host_workspace: bool,
    inference_mode: str = "local-only",
) -> _InitSelection:
    root = Path(project_root).expanduser().resolve()
    catalog = Path(catalog_root).resolve()
    repository = _repository(catalog)
    if not root.is_dir():
        raise ConfigError(f"project directory does not exist: {root}")
    if template is not None:
        load_template_chain(_repository(catalog), template, project_root=root)
    entries = repository.list_named("templates", project_root=root)
    if not entries:
        raise ConfigError(
            f"catalog has no usable starter template under {catalog / 'config/templates'}"
        )
    matches = match_templates(root, catalog)
    top_matches: list[TemplateMatch] = []
    if matches:
        top_priority = matches[0].priority
        top_matches = [item for item in matches if item.priority == top_priority]
    if template is not None:
        default_template: str | None = template
    elif len(top_matches) == 1:
        default_template = top_matches[0].name
    elif not matches and any(entry.name == "base" for entry in entries):
        default_template = "base"
    else:
        default_template = None
    if len(top_matches) == 1:
        item = top_matches[0]
        print(f"Detected template: {item.name} (matched: {', '.join(item.matched)})")
    elif top_matches:
        described = ", ".join(f"{item.name} ({', '.join(item.matched)})" for item in top_matches)
        print(f"Multiple templates match this project: {described}")
    elif not matches:
        print("No template detection pattern matched this project.")
    if tui.raw_mode_supported():
        chosen_template = tui.select_one(
            "Select a template",
            _template_options(catalog, entries, root),
            default=default_template,
        )
    else:
        print("Available templates:")
        for index, entry in enumerate(entries, start=1):
            try:
                description, detect_text = _template_description(catalog, entry.name, root)
            except ConfigError as exc:
                print(f"  {index}. {entry.name} [{entry.source}] [invalid: {exc}]")
                continue
            line = f"  {index}. {entry.name} [{entry.source}]"
            if description:
                line += f" {description}"
            line += detect_text
            print(line)
        while True:
            prompt = f"Select template [1-{len(entries)} or name]"
            if default_template is not None:
                prompt += f" [default: {default_template}]"
            answer = _read_prompt(prompt + ": ")
            if not answer:
                if default_template is None:
                    print("Select a template explicitly.")
                    continue
                chosen_template = default_template
                break
            if answer.isdigit():
                index = int(answer)
                if 1 <= index <= len(entries):
                    chosen_template = entries[index - 1].name
                    break
                print(f"Choose a number between 1 and {len(entries)}.")
                continue
            if any(entry.name == answer for entry in entries):
                chosen_template = answer
                break
            print(f"Unknown template: {answer}")
    load_template_chain(_repository(catalog), chosen_template, project_root=root)

    default_inference = "hosted" if inference_mode == "hosted" else "local"
    chosen_inference = _select_choice(
        "Inference",
        [
            tui.Option(
                "local", "local", description="local inference endpoint (local-only egress)"
            ),
            tui.Option("hosted", "hosted", description="external/hosted provider inference"),
        ],
        default_inference,
    )
    chosen_inference_mode = "hosted" if chosen_inference == "hosted" else "local-only"

    chain = load_template_chain(_repository(catalog), chosen_template, project_root=root)
    recommended = set(chain.recommended_profiles)
    selected = starter_profiles(
        catalog,
        chosen_template,
        project_root=root,
        extra_profiles=extra_profiles,
        excluded_profiles=excluded_profiles,
        inference_mode=chosen_inference_mode,
    )
    profile_entries = repository.list_named("profiles", project_root=root)
    if tui.raw_mode_supported():
        final_profiles = tui.select_many(
            "Select network profiles",
            _profile_options(catalog, profile_entries, root, recommended),
            selected=selected,
            locked=[],
        )
    else:
        print("Available profiles:")
        for index, entry in enumerate(profile_entries, start=1):
            try:
                description = repository.profile(entry.name, project_root=root).description
            except ConfigError as exc:
                description = f"[invalid: {exc}]"
            tags: list[str] = []
            if entry.name in selected:
                tags.append("selected")
            if entry.name in recommended:
                tags.append("recommended")
            if entry.name in _LOCAL_DEFAULT_PROFILES:
                tags.append("default for local inference")
            tag_text = f" [{', '.join(tags)}]" if tags else ""
            line = f"  {index}. {entry.name} [{entry.source}]{tag_text}"
            if description:
                line += f" {description}"
            print(line)
        while True:
            answer = _read_prompt(
                "Toggle profiles by name/number (comma-separated, blank to continue): "
            )
            if not answer:
                break
            tokens = [token.strip() for token in answer.split(",") if token.strip()]
            if not tokens:
                break
            for token in tokens:
                if token.isdigit():
                    index = int(token)
                    if not 1 <= index <= len(profile_entries):
                        print(f"Choose a number between 1 and {len(profile_entries)}.")
                        continue
                    profile_name = profile_entries[index - 1].name
                else:
                    profile_name = token
                    if not any(entry.name == profile_name for entry in profile_entries):
                        print(f"Unknown profile: {profile_name}")
                        continue
                if profile_name in selected:
                    selected.remove(profile_name)
                    print(f"Removed {profile_name}.")
                else:
                    repository.resolve_named_config("profiles", profile_name, project_root=root)
                    selected.append(profile_name)
                    print(f"Added {profile_name}.")
        final_profiles = selected
    final_profiles = validate_starter_profiles(
        catalog,
        final_profiles,
        project_root=root,
        inference_mode=chosen_inference_mode,
    )

    selected_connection = _select_choice(
        "Connection",
        [
            tui.Option(
                "desktop-ssh", "desktop-ssh", description="native Desktop SSH to the sandbox"
            ),
            tui.Option(
                "managed-server",
                "managed-server",
                description="managed OpenCode service on loopback",
            ),
        ],
        connection,
    )
    mount_default = "host" if host_workspace else "none"
    mount = _select_choice(
        "Workspace mount",
        [
            tui.Option("none", "none", description="mountless guest workspace"),
            tui.Option("host", "host", description="mount the resolved project root"),
        ],
        mount_default,
    )
    print("Selected init configuration:")
    print(f"  template: {chosen_template}")
    print(f"  inference: {chosen_inference_mode}")
    print(f"  profiles: {', '.join(final_profiles)}")
    print(f"  connection: {selected_connection}")
    print(f"  workspace mount: {mount}")
    return _InitSelection(
        template=chosen_template,
        profiles=tuple(final_profiles),
        connection=selected_connection,
        host_workspace=mount == "host",
        inference_mode=chosen_inference_mode,
    )


def main(argv: Sequence[str] | None = None) -> int:
    """Parse scaffold arguments, write project-owned config and print next steps."""
    parser = argparse.ArgumentParser(prog="init.py")
    parser.add_argument("--dir", default=".", help="project directory to initialize")
    parser.add_argument("--name", help="project and sandbox name (default: directory name)")
    parser.add_argument("--template", help="catalog template name (default: auto-detect)")
    parser.add_argument(
        "--profile",
        action="append",
        default=[],
        metavar="NAME",
        help="additional network profile to select (repeatable)",
    )
    parser.add_argument(
        "--without-profile",
        action="append",
        default=[],
        metavar="NAME",
        help="omit a template-recommended or local-default profile (repeatable)",
    )
    parser.add_argument(
        "--inference",
        choices=["local", "hosted"],
        default="local",
        help="inference composition mode (default: local)",
    )
    parser.add_argument(
        "--endpoint",
        help=(
            "project local inference endpoint URL or ${VAR} reference "
            "(default: local Ollama endpoint)"
        ),
    )
    parser.add_argument(
        "--list-templates", action="store_true", help="list available templates and exit"
    )
    parser.add_argument(
        "--list-profiles", action="store_true", help="list available profiles and exit"
    )
    parser.add_argument(
        "--interactive",
        "-i",
        action="store_true",
        help="choose template, inference and profiles interactively",
    )
    parser.add_argument(
        "--connection", choices=["desktop-ssh", "managed-server"], default="desktop-ssh"
    )
    parser.add_argument(
        "--host-workspace",
        action="store_true",
        help="declare an explicit host-mounted workspace contract for this project root",
    )
    args = parser.parse_args(argv)
    catalog = cli.catalog_root()
    if args.list_templates or args.list_profiles:
        listing_root = Path(args.dir).expanduser().resolve()
        project_context = listing_root if listing_root.is_dir() else None
        sections: list[str] = []
        if args.list_templates:
            sections.append(format_template_list(catalog, project_context))
        if args.list_profiles:
            sections.append(format_profile_list(catalog, project_context))
        print("\n\n".join(sections))
        return 0
    inference_mode = "hosted" if args.inference == "hosted" else "local-only"
    if args.interactive:
        if not _interactive_available():
            raise Cancelled(
                "interactive mode requires a TTY; pass --template/--profile flags instead"
            )
        selection = _interactive_selection(
            Path(args.dir),
            catalog,
            template=args.template,
            extra_profiles=args.profile,
            excluded_profiles=args.without_profile,
            connection=args.connection,
            host_workspace=args.host_workspace,
            inference_mode=inference_mode,
        )
        result = scaffold_project(
            args.dir,
            catalog_root=catalog,
            name=args.name,
            template=selection.template,
            connection=selection.connection,
            host_workspace=selection.host_workspace,
            profiles=selection.profiles,
            inference_mode=selection.inference_mode,
            local_endpoint=args.endpoint,
        )
    else:
        result = scaffold_project(
            args.dir,
            catalog_root=catalog,
            name=args.name,
            template=args.template,
            connection=args.connection,
            host_workspace=args.host_workspace,
            extra_profiles=args.profile,
            excluded_profiles=args.without_profile,
            inference_mode=inference_mode,
            local_endpoint=args.endpoint,
        )
    print(format_scaffold(result))
    return 0


if __name__ == "__main__":
    raise SystemExit(cli.run_cli(main))
