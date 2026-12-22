"""Interactive and flag-driven project scaffold command entry point."""

from __future__ import annotations

import argparse
import sys
from collections.abc import Callable, Sequence
from pathlib import Path
from typing import cast

from sandboxspec import bootstrap
from sandboxspec.domain.catalog import CatalogEntry
from sandboxspec.domain.errors import Cancelled, ConfigError
from sandboxspec.domain.scaffold import (
    LOCAL_DEFAULT_PROFILES,
    InitSelection,
    ScaffoldResult,
    TemplateMatch,
    describe_template_matches,
    top_template_matches,
)
from sandboxspec.entrypoints import presentation, tui
from sandboxspec.entrypoints.cli import settings_bound


def _legacy_override(name: str) -> Callable[..., object] | None:
    shim = sys.modules.get("sandboxspec.scaffold")
    if shim is None:
        return None
    candidate = getattr(shim, name, None)
    if candidate is None or candidate is globals().get(name) or not callable(candidate):
        return None
    return cast("Callable[..., object]", candidate)


def _interactive_available() -> bool:
    override = _legacy_override("_interactive_available")
    if override is not None:
        return bool(override())
    return sys.stdin.isatty()


def _read_prompt(prompt: str) -> str:
    override = _legacy_override("_read_prompt")
    if override is not None:
        return cast("str", override(prompt))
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
    service = bootstrap.build_scaffold_project_service(catalog)
    options: list[tui.Option] = []
    for entry in entries:
        hint = f"[{entry.source}]"
        try:
            description, detect_text = service.template_description(entry.name, root)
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
    service = bootstrap.build_scaffold_project_service(catalog)
    options: list[tui.Option] = []
    for entry in entries:
        hint = f"[{entry.source}]"
        try:
            description = service.profile_description(entry.name, root)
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
        if entry.name in LOCAL_DEFAULT_PROFILES:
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


def _require_template_entries(
    service: bootstrap.ScaffoldProjectService, root: Path
) -> list[CatalogEntry]:
    entries = service.list_templates(project_root=root)
    if not entries:
        raise ConfigError(
            f"catalog has no usable starter template under {service.catalog_templates_dir()}"
        )
    return entries


def _default_template(
    template: str | None,
    matches: Sequence[TemplateMatch],
    top_matches: Sequence[TemplateMatch],
    entries: Sequence[CatalogEntry],
) -> str | None:
    if template is not None:
        return template
    if len(top_matches) == 1:
        return top_matches[0].name
    if not matches and any(entry.name == "base" for entry in entries):
        return "base"
    return None


def _print_template_detection(
    matches: Sequence[TemplateMatch], top_matches: Sequence[TemplateMatch]
) -> None:
    if len(top_matches) == 1:
        item = top_matches[0]
        print(f"Detected template: {item.name} (matched: {', '.join(item.matched)})")
    elif top_matches:
        described = describe_template_matches(top_matches)
        print(f"Multiple templates match this project: {described}")
    elif not matches:
        print("No template detection pattern matched this project.")


def _template_listing_line(
    service: bootstrap.ScaffoldProjectService,
    entry: CatalogEntry,
    index: int,
    root: Path,
) -> str:
    try:
        description, detect_text = service.template_description(entry.name, root)
    except ConfigError as exc:
        return f"  {index}. {entry.name} [{entry.source}] [invalid: {exc}]"
    line = f"  {index}. {entry.name} [{entry.source}]"
    if description:
        line += f" {description}"
    return line + detect_text


def _print_template_listing(
    service: bootstrap.ScaffoldProjectService,
    entries: Sequence[CatalogEntry],
    root: Path,
) -> None:
    print("Available templates:")
    for index, entry in enumerate(entries, start=1):
        print(_template_listing_line(service, entry, index, root))


def _template_prompt(entries: Sequence[CatalogEntry], default_template: str | None) -> str:
    prompt = f"Select template [1-{len(entries)} or name]"
    if default_template is not None:
        prompt += f" [default: {default_template}]"
    return prompt + ": "


def _resolve_template_answer(answer: str, entries: Sequence[CatalogEntry]) -> str | None:
    if answer.isdigit():
        index = int(answer)
        if 1 <= index <= len(entries):
            return entries[index - 1].name
        print(f"Choose a number between 1 and {len(entries)}.")
        return None
    if any(entry.name == answer for entry in entries):
        return answer
    print(f"Unknown template: {answer}")
    return None


def _choose_template_console(
    service: bootstrap.ScaffoldProjectService,
    entries: Sequence[CatalogEntry],
    root: Path,
    default_template: str | None,
) -> str:
    _print_template_listing(service, entries, root)
    while True:
        answer = _read_prompt(_template_prompt(entries, default_template))
        if not answer:
            if default_template is not None:
                return default_template
            print("Select a template explicitly.")
            continue
        chosen = _resolve_template_answer(answer, entries)
        if chosen is not None:
            return chosen


def _choose_template(
    catalog: Path,
    service: bootstrap.ScaffoldProjectService,
    root: Path,
    template: str | None,
) -> str:
    if template is not None:
        service.template_chain(template, project_root=root)
    entries = _require_template_entries(service, root)
    matches = service.match_templates(root)
    top_matches = top_template_matches(matches)
    default_template = _default_template(template, matches, top_matches, entries)
    _print_template_detection(matches, top_matches)
    if tui.raw_mode_supported():
        chosen = tui.select_one(
            "Select a template",
            _template_options(catalog, entries, root),
            default=default_template,
        )
    else:
        chosen = _choose_template_console(service, entries, root, default_template)
    service.template_chain(chosen, project_root=root)
    return chosen


def _choose_inference_mode(inference_mode: str) -> str:
    default = "hosted" if inference_mode == "hosted" else "local"
    chosen = _select_choice(
        "Inference",
        [
            tui.Option(
                "local", "local", description="local inference endpoint (local-only egress)"
            ),
            tui.Option("hosted", "hosted", description="external/hosted provider inference"),
        ],
        default,
    )
    return "hosted" if chosen == "hosted" else "local-only"


def _profile_description(service: bootstrap.ScaffoldProjectService, name: str, root: Path) -> str:
    try:
        return service.profile_description(name, root)
    except ConfigError as exc:
        return f"[invalid: {exc}]"


def _profile_tags(name: str, selected: Sequence[str], recommended: set[str]) -> list[str]:
    tags: list[str] = []
    if name in selected:
        tags.append("selected")
    if name in recommended:
        tags.append("recommended")
    if name in LOCAL_DEFAULT_PROFILES:
        tags.append("default for local inference")
    return tags


def _profile_listing_line(
    entry: CatalogEntry,
    index: int,
    description: str,
    tags: Sequence[str],
) -> str:
    tag_text = f" [{', '.join(tags)}]" if tags else ""
    line = f"  {index}. {entry.name} [{entry.source}]{tag_text}"
    if description:
        line += f" {description}"
    return line


def _print_profile_listing(
    service: bootstrap.ScaffoldProjectService,
    entries: Sequence[CatalogEntry],
    root: Path,
    selected: Sequence[str],
    recommended: set[str],
) -> None:
    print("Available profiles:")
    for index, entry in enumerate(entries, start=1):
        description = _profile_description(service, entry.name, root)
        tags = _profile_tags(entry.name, selected, recommended)
        print(_profile_listing_line(entry, index, description, tags))


def _resolve_profile_token(token: str, entries: Sequence[CatalogEntry]) -> str | None:
    if token.isdigit():
        index = int(token)
        if not 1 <= index <= len(entries):
            print(f"Choose a number between 1 and {len(entries)}.")
            return None
        return entries[index - 1].name
    if not any(entry.name == token for entry in entries):
        print(f"Unknown profile: {token}")
        return None
    return token


def _toggle_profile(
    service: bootstrap.ScaffoldProjectService,
    root: Path,
    selected: list[str],
    name: str,
) -> None:
    if name in selected:
        selected.remove(name)
        print(f"Removed {name}.")
        return
    service.resolve_named_profile(name, root)
    selected.append(name)
    print(f"Added {name}.")


def _apply_profile_tokens(
    service: bootstrap.ScaffoldProjectService,
    root: Path,
    entries: Sequence[CatalogEntry],
    selected: list[str],
    answer: str,
) -> bool:
    tokens = [token.strip() for token in answer.split(",") if token.strip()]
    if not tokens:
        return False
    for token in tokens:
        name = _resolve_profile_token(token, entries)
        if name is not None:
            _toggle_profile(service, root, selected, name)
    return True


def _choose_profiles_console(
    service: bootstrap.ScaffoldProjectService,
    entries: Sequence[CatalogEntry],
    root: Path,
    selected: list[str],
    recommended: set[str],
) -> list[str]:
    _print_profile_listing(service, entries, root, selected, recommended)
    while True:
        answer = _read_prompt(
            "Toggle profiles by name/number (comma-separated, blank to continue): "
        )
        if not answer or not _apply_profile_tokens(service, root, entries, selected, answer):
            break
    return selected


def _choose_profiles(
    catalog: Path,
    service: bootstrap.ScaffoldProjectService,
    root: Path,
    *,
    template: str,
    extra_profiles: Sequence[str],
    excluded_profiles: Sequence[str],
    inference_mode: str,
) -> list[str]:
    chain = service.template_chain(template, project_root=root)
    recommended = set(chain.recommended_profiles)
    selected = service.starter_profiles(
        template,
        project_root=root,
        extra_profiles=extra_profiles,
        excluded_profiles=excluded_profiles,
        inference_mode=inference_mode,
    )
    profile_entries = service.list_profiles(project_root=root)
    if tui.raw_mode_supported():
        final_profiles = tui.select_many(
            "Select network profiles",
            _profile_options(catalog, profile_entries, root, recommended),
            selected=selected,
            locked=[],
        )
    else:
        final_profiles = _choose_profiles_console(
            service, profile_entries, root, selected, recommended
        )
    return service.validate_starter_profiles(
        final_profiles,
        project_root=root,
        inference_mode=inference_mode,
    )


def _choose_connection(connection: str) -> str:
    return _select_choice(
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


def _choose_workspace_mount(*, host_workspace: bool) -> str:
    mount_default = "host" if host_workspace else "none"
    return _select_choice(
        "Workspace mount",
        [
            tui.Option("none", "none", description="mountless guest workspace"),
            tui.Option("host", "host", description="mount the resolved project root"),
        ],
        mount_default,
    )


def _format_init_summary(selection: InitSelection, mount: str) -> str:
    return "\n".join(
        [
            "Selected init configuration:",
            f"  template: {selection.template}",
            f"  inference: {selection.inference_mode}",
            f"  profiles: {', '.join(selection.profiles)}",
            f"  connection: {selection.connection}",
            f"  workspace mount: {mount}",
        ]
    )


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
) -> InitSelection:
    catalog = Path(catalog_root).resolve()
    service = bootstrap.build_scaffold_project_service(catalog)
    root = service.require_project_directory(project_root)
    chosen_template = _choose_template(catalog, service, root, template)
    chosen_inference_mode = _choose_inference_mode(inference_mode)
    final_profiles = _choose_profiles(
        catalog,
        service,
        root,
        template=chosen_template,
        extra_profiles=extra_profiles,
        excluded_profiles=excluded_profiles,
        inference_mode=chosen_inference_mode,
    )
    selected_connection = _choose_connection(connection)
    mount = _choose_workspace_mount(host_workspace=host_workspace)
    selection = InitSelection(
        template=chosen_template,
        profiles=tuple(final_profiles),
        connection=selected_connection,
        host_workspace=mount == "host",
        inference_mode=chosen_inference_mode,
    )
    print(_format_init_summary(selection, mount))
    return selection


def _build_parser() -> argparse.ArgumentParser:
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
    return parser


def _print_catalog_listings(
    service: bootstrap.ScaffoldProjectService,
    directory: str,
    *,
    include_templates: bool,
    include_profiles: bool,
) -> None:
    project_context = service.existing_project_root(directory)
    sections: list[str] = []
    if include_templates:
        sections.append(
            presentation.format_template_list(service.template_listing_rows(project_context))
        )
    if include_profiles:
        sections.append(
            presentation.format_profile_list(service.profile_listing_rows(project_context))
        )
    print("\n\n".join(sections))


def _scaffold_interactive(
    args: argparse.Namespace,
    service: bootstrap.ScaffoldProjectService,
    catalog: Path,
    *,
    inference_mode: str,
) -> ScaffoldResult:
    if not _interactive_available():
        raise Cancelled("interactive mode requires a TTY; pass --template/--profile flags instead")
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
    return service.scaffold_project(
        args.dir,
        name=args.name,
        template=selection.template,
        connection=selection.connection,
        host_workspace=selection.host_workspace,
        profiles=selection.profiles,
        inference_mode=selection.inference_mode,
        local_endpoint=args.endpoint,
    )


def _scaffold_from_args(
    args: argparse.Namespace,
    service: bootstrap.ScaffoldProjectService,
    catalog: Path,
) -> ScaffoldResult:
    inference_mode = "hosted" if args.inference == "hosted" else "local-only"
    if args.interactive:
        return _scaffold_interactive(args, service, catalog, inference_mode=inference_mode)
    return service.scaffold_project(
        args.dir,
        name=args.name,
        template=args.template,
        connection=args.connection,
        host_workspace=args.host_workspace,
        extra_profiles=args.profile,
        excluded_profiles=args.without_profile,
        inference_mode=inference_mode,
        local_endpoint=args.endpoint,
    )


@settings_bound
def main(argv: Sequence[str] | None = None) -> int:
    """Parse scaffold arguments, write project-owned config and print next steps."""
    app = bootstrap.current_app()
    args = _build_parser().parse_args(argv)
    catalog = app.catalog_root()
    service = bootstrap.build_scaffold_project_service(catalog, settings=app.settings)
    if args.list_templates or args.list_profiles:
        _print_catalog_listings(
            service,
            args.dir,
            include_templates=args.list_templates,
            include_profiles=args.list_profiles,
        )
        return 0
    result = _scaffold_from_args(args, service, catalog)
    print(presentation.format_scaffold(result))
    return 0
