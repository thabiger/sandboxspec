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
    if template is not None:
        service.template_chain(template, project_root=root)
    entries = service.list_templates(project_root=root)
    if not entries:
        raise ConfigError(
            f"catalog has no usable starter template under {service.catalog_templates_dir()}"
        )
    matches = service.match_templates(root)
    top_matches: list[TemplateMatch] = top_template_matches(matches)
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
        described = describe_template_matches(top_matches)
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
                description, detect_text = service.template_description(entry.name, root)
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
    service.template_chain(chosen_template, project_root=root)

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

    chain = service.template_chain(chosen_template, project_root=root)
    recommended = set(chain.recommended_profiles)
    selected = service.starter_profiles(
        chosen_template,
        project_root=root,
        extra_profiles=extra_profiles,
        excluded_profiles=excluded_profiles,
        inference_mode=chosen_inference_mode,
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
        print("Available profiles:")
        for index, entry in enumerate(profile_entries, start=1):
            try:
                description = service.profile_description(entry.name, root)
            except ConfigError as exc:
                description = f"[invalid: {exc}]"
            tags: list[str] = []
            if entry.name in selected:
                tags.append("selected")
            if entry.name in recommended:
                tags.append("recommended")
            if entry.name in LOCAL_DEFAULT_PROFILES:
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
                    service.resolve_named_profile(profile_name, root)
                    selected.append(profile_name)
                    print(f"Added {profile_name}.")
        final_profiles = selected
    final_profiles = service.validate_starter_profiles(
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
    return InitSelection(
        template=chosen_template,
        profiles=tuple(final_profiles),
        connection=selected_connection,
        host_workspace=mount == "host",
        inference_mode=chosen_inference_mode,
    )


@settings_bound
def main(argv: Sequence[str] | None = None) -> int:
    """Parse scaffold arguments, write project-owned config and print next steps."""
    app = bootstrap.current_app()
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
    catalog = app.catalog_root()
    service = bootstrap.build_scaffold_project_service(catalog, settings=app.settings)
    if args.list_templates or args.list_profiles:
        project_context = service.existing_project_root(args.dir)
        sections: list[str] = []
        if args.list_templates:
            sections.append(
                presentation.format_template_list(service.template_listing_rows(project_context))
            )
        if args.list_profiles:
            sections.append(
                presentation.format_profile_list(service.profile_listing_rows(project_context))
            )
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
        result = service.scaffold_project(
            args.dir,
            name=args.name,
            template=selection.template,
            connection=selection.connection,
            host_workspace=selection.host_workspace,
            profiles=selection.profiles,
            inference_mode=selection.inference_mode,
            local_endpoint=args.endpoint,
        )
    else:
        result = service.scaffold_project(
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
    print(presentation.format_scaffold(result))
    return 0
