"""Project scaffolding use case: detect templates, derive starters and write config.

Safety note: the service resolves the project root, rejects existing manifests
and environment layers before writing, and removes files created by this
attempt when catalog validation fails; filesystem I/O stays behind the
workspace file gateway.
"""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path

from sandboxspec.domain import values
from sandboxspec.domain.catalog import CatalogEntry
from sandboxspec.domain.errors import ConfigError, ConflictError
from sandboxspec.domain.project import ProjectSpec
from sandboxspec.domain.scaffold import (
    LOCAL_DEFAULT_PROFILES,
    ProfileListingRow,
    ScaffoldResult,
    TemplateListingRow,
    TemplateMatch,
    build_inference_block,
    build_starter_manifest,
    derive_project_name,
    derive_starter_profiles,
    select_template_match,
    sort_template_matches,
    starter_environment,
    validate_connection,
    validate_inference_mode,
    validate_profile_selection,
)
from sandboxspec.domain.templates import TemplateChain, load_template_chain
from sandboxspec.services.ports import ScaffoldCatalog, WorkspaceFilesGateway


@dataclass(frozen=True)
class ScaffoldProjectPorts:
    """Catalog and workspace file ports for project scaffolding."""

    catalog: ScaffoldCatalog
    files: WorkspaceFilesGateway


class ScaffoldProjectService:
    """Detect templates, build starter manifests and create project-owned config."""

    def __init__(
        self,
        ports: ScaffoldProjectPorts,
        *,
        catalog_root: str | Path | None = None,
    ) -> None:
        """Bind scaffolding to catalog and workspace file ports."""
        self._ports = ports
        self._catalog_root = None if catalog_root is None else Path(catalog_root)

    def catalog_templates_dir(self) -> Path:
        """Return the catalog templates directory used in missing-template errors."""
        if self._catalog_root is not None:
            return self._catalog_root / "config" / "templates"
        repo_root = getattr(self._ports.catalog, "repo_root", None)
        if isinstance(repo_root, (str, Path)):
            return Path(repo_root) / "config" / "templates"
        getter: object = getattr(self._ports.catalog, "catalog_templates_root", None)
        if callable(getter):
            value: object = getter()
            if isinstance(value, (str, Path)):
                return Path(value)
        return Path("config/templates")

    def resolve_project_root(self, directory: str | Path) -> Path:
        """Resolve a project directory argument to an absolute path."""
        return self._ports.files.resolve_project_root(directory)

    def require_project_directory(self, project_root: str | Path) -> Path:
        """Resolve and require an existing project directory."""
        root = self.resolve_project_root(project_root)
        if not self._ports.files.is_directory(root):
            raise ConfigError(f"project directory does not exist: {root}")
        return root

    def existing_project_root(self, directory: str | Path) -> Path | None:
        """Return the resolved project root when the directory exists, else None."""
        root = self.resolve_project_root(directory)
        return root if self._ports.files.is_directory(root) else None

    def list_templates(self, project_root: str | Path | None = None) -> list[CatalogEntry]:
        """Return effective catalog templates with layer provenance."""
        return self._ports.catalog.list_named("templates", project_root=project_root)

    def list_profiles(self, project_root: str | Path | None = None) -> list[CatalogEntry]:
        """Return effective catalog profiles with layer provenance."""
        return self._ports.catalog.list_named("profiles", project_root=project_root)

    def template_chain(self, name: str, project_root: str | Path | None = None) -> TemplateChain:
        """Resolve a template and its extends chain deterministically."""
        return load_template_chain(self._ports.catalog, name, project_root=project_root)

    def resolve_named_profile(self, name: str, project_root: str | Path | None = None) -> Path:
        """Resolve a named profile from catalog or project-local configuration."""
        return self._ports.catalog.resolve_named_config("profiles", name, project_root=project_root)

    def match_templates(self, project_root: str | Path) -> list[TemplateMatch]:
        """Return catalog templates whose detect patterns match the project."""
        root = self.resolve_project_root(project_root)
        matches: list[TemplateMatch] = []
        for entry in self._ports.catalog.list_named("templates", project_root=root):
            template = self._ports.catalog.template(entry.name, project_root=root)
            detect = template.detect
            if detect is None:
                continue
            matched = tuple(self._ports.files.match_patterns(root, detect.files))
            if matched:
                matches.append(
                    TemplateMatch(
                        name=entry.name,
                        source=entry.source,
                        priority=detect.priority,
                        matched=matched,
                    )
                )
        return sort_template_matches(matches)

    def detect_template(self, project_root: str | Path) -> str:
        """Select a catalog template from declarative detect patterns."""
        root = self.resolve_project_root(project_root)
        matches = self.match_templates(root)
        if not matches:
            entries = self._ports.catalog.list_named("templates", project_root=root)
            if not any(entry.name == "base" for entry in entries):
                raise ConfigError(
                    f"catalog has no usable starter template under {self.catalog_templates_dir()}"
                )
            self._ports.catalog.resolve_named_config("templates", "base", project_root=root)
            return "base"
        return select_template_match(matches)

    def template_description(
        self, name: str, project_root: str | Path | None = None
    ) -> tuple[str, str]:
        """Return a template description and detection metadata suffix."""
        template = self._ports.catalog.template(name, project_root=project_root)
        description = template.description
        detect = template.detect
        if detect is None:
            return description, ""
        patterns = ", ".join(detect.files)
        return description, f" (detects: {patterns}; priority {detect.priority})"

    def profile_description(self, name: str, project_root: str | Path | None = None) -> str:
        """Return the reviewed description for a profile."""
        return self._ports.catalog.profile(name, project_root=project_root).description

    def template_listing_rows(
        self, project_root: str | Path | None = None
    ) -> list[TemplateListingRow]:
        """Return template listing rows with provenance and validation errors."""
        root = None if project_root is None else Path(project_root)
        rows: list[TemplateListingRow] = []
        for entry in self._ports.catalog.list_named("templates", project_root=root):
            try:
                description, detect_text = self.template_description(entry.name, root)
            except ConfigError as exc:
                rows.append(
                    TemplateListingRow(
                        name=entry.name,
                        source=entry.source,
                        replaces=entry.replaces,
                        error=str(exc),
                    )
                )
                continue
            rows.append(
                TemplateListingRow(
                    name=entry.name,
                    source=entry.source,
                    replaces=entry.replaces,
                    description=description,
                    detect_text=detect_text,
                )
            )
        return rows

    def profile_listing_rows(
        self, project_root: str | Path | None = None
    ) -> list[ProfileListingRow]:
        """Return profile listing rows with provenance and validation errors."""
        root = None if project_root is None else Path(project_root)
        rows: list[ProfileListingRow] = []
        for entry in self._ports.catalog.list_named("profiles", project_root=root):
            local_default = entry.name in LOCAL_DEFAULT_PROFILES
            try:
                description = self.profile_description(entry.name, root)
            except ConfigError as exc:
                rows.append(
                    ProfileListingRow(
                        name=entry.name,
                        source=entry.source,
                        replaces=entry.replaces,
                        error=str(exc),
                        default_for_local_inference=local_default,
                    )
                )
                continue
            rows.append(
                ProfileListingRow(
                    name=entry.name,
                    source=entry.source,
                    replaces=entry.replaces,
                    description=description,
                    default_for_local_inference=local_default,
                )
            )
        return rows

    def starter_profiles(
        self,
        template_name: str,
        *,
        project_root: str | Path | None = None,
        extra_profiles: Sequence[str] = (),
        excluded_profiles: Sequence[str] = (),
        inference_mode: str = "local-only",
    ) -> list[str]:
        """Return the reviewed starter profile set for a template and inference mode."""
        validate_inference_mode(inference_mode)
        chain = load_template_chain(self._ports.catalog, template_name, project_root=project_root)
        profiles = derive_starter_profiles(
            chain.recommended_profiles,
            template_name=template_name,
            extra_profiles=extra_profiles,
            excluded_profiles=excluded_profiles,
            inference_mode=inference_mode,
        )
        for name in profiles:
            self._ports.catalog.resolve_named_config("profiles", name, project_root=project_root)
        return profiles

    def validate_starter_profiles(
        self,
        profiles: Sequence[str],
        *,
        project_root: str | Path | None = None,
        inference_mode: str = "local-only",
    ) -> list[str]:
        """Validate an explicit starter profile selection for the chosen inference mode."""
        ordered = validate_profile_selection(profiles, inference_mode=inference_mode)
        for name in ordered:
            self._ports.catalog.resolve_named_config("profiles", name, project_root=project_root)
        return ordered

    def starter_manifest(
        self,
        *,
        name: str,
        template: str,
        connection: str = "desktop-ssh",
        host_workspace: bool = False,
        project_root: str | Path | None = None,
        profiles: Sequence[str] | None = None,
        inference_mode: str = "local-only",
        local_endpoint: str | None = None,
    ) -> dict[str, object]:
        """Build the project-owned composition manifest for a starter."""
        validate_connection(connection)
        validate_inference_mode(inference_mode)
        if profiles is None:
            selected_profiles = self.starter_profiles(
                template,
                project_root=project_root,
                inference_mode=inference_mode,
            )
        else:
            selected_profiles = self.validate_starter_profiles(
                profiles,
                project_root=project_root,
                inference_mode=inference_mode,
            )
        build_inference_block(
            selected_profiles,
            inference_mode=inference_mode,
            local_endpoint=local_endpoint,
        )
        template_layer_exists = template != "base" and (
            self._ports.catalog.catalog_reference_exists(
                f"environments/{template}.sbxenv.yaml",
                allowed_suffixes=(".yaml", ".yml"),
            )
        )
        return build_starter_manifest(
            name=name,
            template=template,
            profiles=selected_profiles,
            connection=connection,
            host_workspace=host_workspace,
            inference_mode=inference_mode,
            local_endpoint=local_endpoint,
            template_layer_exists=template_layer_exists,
        )

    def _resolve_scaffold_target(
        self, project_root: str | Path, *, host_workspace: bool
    ) -> tuple[Path, Path]:
        files = self._ports.files
        root = files.resolve_project_root(project_root)
        if not files.is_directory(root):
            raise ConfigError(f"project directory does not exist: {root}")
        if host_workspace and files.is_unsafe_host_workspace_root(root):
            raise ConfigError("host workspace may not mount the filesystem root or home directory")
        manifest_path = files.workspace_manifest_path(root)
        if files.path_exists(manifest_path):
            raise ConflictError(f"workspace is already initialized: {manifest_path}")
        return root, manifest_path

    def _resolve_template_name(self, root: Path, template: str | None) -> str:
        template_name = template if template is not None else self.detect_template(root)
        if not values.PROFILE_NAME_RE.fullmatch(template_name):
            raise ConfigError(f"invalid template name: {template_name!r}")
        load_template_chain(self._ports.catalog, template_name, project_root=root)
        return template_name

    def _select_scaffold_profiles(
        self,
        template_name: str,
        root: Path,
        *,
        profiles: Sequence[str] | None,
        extra_profiles: Sequence[str],
        excluded_profiles: Sequence[str],
        inference_mode: str,
    ) -> list[str]:
        if profiles is not None:
            return self.validate_starter_profiles(
                profiles,
                project_root=root,
                inference_mode=inference_mode,
            )
        return self.starter_profiles(
            template_name,
            project_root=root,
            extra_profiles=extra_profiles,
            excluded_profiles=excluded_profiles,
            inference_mode=inference_mode,
        )

    def _require_environment_path(self, root: Path, project_name: str) -> tuple[Path, Path]:
        config_dir = self._ports.files.workspace_config_dir(root)
        environment_path = config_dir / f"{project_name}.sbxenv.yaml"
        if self._ports.files.path_exists(environment_path):
            raise ConflictError(f"project environment layer already exists: {environment_path}")
        return config_dir, environment_path

    def _write_and_load_project(
        self,
        root: Path,
        config_dir: Path,
        manifest_path: Path,
        environment_path: Path,
        *,
        environment_data: Mapping[str, object],
        manifest: Mapping[str, object],
    ) -> ProjectSpec:
        created: list[Path] = []
        try:
            created = self._ports.files.write_scaffold_files(
                config_dir,
                manifest_path,
                environment_path,
                environment_data=environment_data,
                manifest_data=manifest,
            )
            return self._ports.catalog.project(None, project_root=root)
        except Exception:
            if created:
                self._ports.files.remove_created(created)
            raise

    def scaffold_project(
        self,
        project_root: str | Path,
        *,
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
        """Create reviewed project-owned sandbox configuration without overwriting."""
        if profiles is not None and (extra_profiles or excluded_profiles):
            raise ConfigError(
                "profiles may not be combined with extra_profiles or excluded_profiles"
            )
        root, manifest_path = self._resolve_scaffold_target(
            project_root, host_workspace=host_workspace
        )
        project_name = values.validate_project_name(
            name if name is not None else derive_project_name(root)
        )
        template_name = self._resolve_template_name(root, template)
        final_profiles = self._select_scaffold_profiles(
            template_name,
            root,
            profiles=profiles,
            extra_profiles=extra_profiles,
            excluded_profiles=excluded_profiles,
            inference_mode=inference_mode,
        )
        manifest = self.starter_manifest(
            name=project_name,
            template=template_name,
            connection=connection,
            host_workspace=host_workspace,
            project_root=root,
            profiles=final_profiles,
            inference_mode=inference_mode,
            local_endpoint=local_endpoint,
        )
        config_dir, environment_path = self._require_environment_path(root, project_name)
        environment_data = starter_environment(project_name, host_workspace=host_workspace)
        loaded = self._write_and_load_project(
            root,
            config_dir,
            manifest_path,
            environment_path,
            environment_data=environment_data,
            manifest=manifest,
        )
        return _scaffold_result(root, manifest_path, environment_path, loaded)


def _scaffold_result(
    root: Path,
    manifest_path: Path,
    environment_path: Path,
    loaded: ProjectSpec,
) -> ScaffoldResult:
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
