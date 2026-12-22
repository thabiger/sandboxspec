"""Project scaffolding use case: detect templates, derive starters and write config.

Safety note: the service resolves the project root, rejects existing manifests
and environment layers before writing, and removes files created by this
attempt when catalog validation fails; filesystem I/O stays behind the
workspace file gateway.
"""

from __future__ import annotations

from collections.abc import Sequence
from dataclasses import dataclass
from pathlib import Path

from sandboxspec.domain import values
from sandboxspec.domain.catalog import CatalogEntry
from sandboxspec.domain.errors import ConfigError, ConflictError
from sandboxspec.domain.operations import (
    TemplateLayerPresence,
    WorkspaceMountMode,
)
from sandboxspec.domain.project import ProjectSpec
from sandboxspec.domain.scaffold import (
    LOCAL_DEFAULT_PROFILES,
    ProfileListingRow,
    ProfileSelectionRequest,
    ScaffoldResult,
    StarterEnvironmentRequest,
    StarterManifestSpec,
    StarterProfileRequest,
    TemplateListingRow,
    TemplateMatch,
    build_inference_block,
    build_starter_manifest,
    derive_project_name,
    derive_starter_profiles,
    select_template_match,
    sort_template_matches,
    starter_environment,
    starter_environment_variables,
    unseeded_endpoint_variables,
    validate_connection,
    validate_inference_mode,
    validate_profile_selection,
)
from sandboxspec.domain.templates import TemplateChain, load_template_chain
from sandboxspec.services.ports import (
    ScaffoldCatalog,
    ScaffoldFileWriteRequest,
    WorkspaceFilesGateway,
)


@dataclass(frozen=True)
class ScaffoldProjectPorts:
    """Catalog and workspace file ports for project scaffolding."""

    catalog: ScaffoldCatalog
    files: WorkspaceFilesGateway


@dataclass(frozen=True)
class StarterProfilesRequest:
    """Inputs for selecting reviewed starter profiles for a template.

    Args:
        template_name: Catalog template whose recommendations are composed.
        project_root: Optional project-owned configuration root.
        extra_profiles: Additional profiles to append in order.
        excluded_profiles: Template-recommended or local-default profiles to omit.
        inference_mode: ``local-only`` or ``hosted`` inference mode.
    """

    template_name: str
    project_root: str | Path | None = None
    extra_profiles: Sequence[str] = ()
    excluded_profiles: Sequence[str] = ()
    inference_mode: str = "local-only"


@dataclass(frozen=True)
class ValidateStarterProfilesRequest:
    """Inputs for validating an explicit starter profile selection.

    Args:
        profiles: Explicit profile names to validate and deduplicate.
        project_root: Optional project-owned configuration root.
        inference_mode: ``local-only`` or ``hosted`` inference mode.
    """

    profiles: Sequence[str]
    project_root: str | Path | None = None
    inference_mode: str = "local-only"


@dataclass(frozen=True)
class StarterManifestRequest:
    """Inputs for building one starter project-owned manifest.

    Args:
        name: Validated project and sandbox name.
        template: Validated catalog template name.
        connection: OpenCode connection strategy.
        workspace_mount: Mountless default or explicit host workspace contract.
        project_root: Optional project-owned configuration root for catalog lookup.
        profiles: Explicit starter profiles, or None to derive template defaults.
        inference_mode: ``local-only`` or ``hosted`` inference mode.
        local_endpoint: Optional local inference endpoint URL or variable reference.
    """

    name: str
    template: str
    connection: str = "desktop-ssh"
    workspace_mount: WorkspaceMountMode = WorkspaceMountMode.NONE
    project_root: str | Path | None = None
    profiles: Sequence[str] | None = None
    inference_mode: str = "local-only"
    local_endpoint: str | None = None


@dataclass(frozen=True)
class ScaffoldProjectRequest:
    """Inputs for scaffolding one project-owned sandbox configuration.

    Args:
        project_root: Project directory to initialize.
        name: Optional explicit project name; defaults from the directory.
        template: Optional template name; defaults to detection.
        connection: OpenCode connection strategy.
        workspace_mount: Mountless default or explicit host workspace contract.
        extra_profiles: Additional profiles to append in order.
        excluded_profiles: Template-recommended or local-default profiles to omit.
        profiles: Explicit profiles; cannot combine with extra/excluded profiles.
        inference_mode: ``local-only`` or ``hosted`` inference mode.
        local_endpoint: Optional local inference endpoint URL or variable reference.
    """

    project_root: str | Path
    name: str | None = None
    template: str | None = None
    connection: str = "desktop-ssh"
    workspace_mount: WorkspaceMountMode = WorkspaceMountMode.NONE
    extra_profiles: Sequence[str] = ()
    excluded_profiles: Sequence[str] = ()
    profiles: Sequence[str] | None = None
    inference_mode: str = "local-only"
    local_endpoint: str | None = None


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

    def starter_profiles(self, request: StarterProfilesRequest) -> list[str]:
        """Return the reviewed starter profile set for a template and inference mode.

        Validates the inference mode before loading the template chain, derives
        the starter profiles, then resolves each selected profile from the
        catalog or project-local configuration.

        Args:
            request: Template, root, profile adjustments and inference mode.

        Returns:
            Ordered starter profile names.

        Raises:
            ConfigError: The mode, template chain, exclusion or profile is invalid.
        """
        validate_inference_mode(request.inference_mode)
        chain = load_template_chain(
            self._ports.catalog,
            request.template_name,
            project_root=request.project_root,
        )
        profiles = derive_starter_profiles(
            StarterProfileRequest(
                template_name=request.template_name,
                recommended_profiles=chain.recommended_profiles,
                extra_profiles=request.extra_profiles,
                excluded_profiles=request.excluded_profiles,
                inference_mode=request.inference_mode,
            )
        )
        for name in profiles:
            self._ports.catalog.resolve_named_config(
                "profiles", name, project_root=request.project_root
            )
        return profiles

    def validate_starter_profiles(self, request: ValidateStarterProfilesRequest) -> list[str]:
        """Validate an explicit starter profile selection for the chosen inference mode.

        Deduplicates the ordered selection, enforces local-only inference rules
        and resolves each profile from catalog or project-local configuration.

        Args:
            request: Explicit profile names, root and inference mode.

        Returns:
            Deduplicated profile names in first-seen order.

        Raises:
            ConfigError: The selection or mode is invalid or a profile is missing.
        """
        ordered = validate_profile_selection(
            ProfileSelectionRequest(
                profiles=request.profiles,
                inference_mode=request.inference_mode,
            )
        )
        for name in ordered:
            self._ports.catalog.resolve_named_config(
                "profiles", name, project_root=request.project_root
            )
        return ordered

    def starter_manifest(self, request: StarterManifestRequest) -> dict[str, object]:
        """Build the project-owned composition manifest for a starter.

        Validates connection and inference mode first, resolves or validates
        profiles, builds the inference block, checks template layer presence for
        non-base templates and then emits the manifest with legacy key order.

        Args:
            request: Starter identity, options, inference and optional profiles.

        Returns:
            Composition manifest mapping.

        Raises:
            ConfigError: Connection, mode, profile, endpoint or template lookup
                validation failed.
        """
        validate_connection(request.connection)
        validate_inference_mode(request.inference_mode)
        if request.profiles is None:
            selected_profiles = self.starter_profiles(
                StarterProfilesRequest(
                    template_name=request.template,
                    project_root=request.project_root,
                    inference_mode=request.inference_mode,
                )
            )
        else:
            selected_profiles = self.validate_starter_profiles(
                ValidateStarterProfilesRequest(
                    profiles=request.profiles,
                    project_root=request.project_root,
                    inference_mode=request.inference_mode,
                )
            )
        build_inference_block(
            selected_profiles,
            inference_mode=request.inference_mode,
            local_endpoint=request.local_endpoint,
        )
        template_layer = TemplateLayerPresence.ABSENT
        if request.template != "base" and (
            self._ports.catalog.catalog_reference_exists(
                f"environments/{request.template}.sbxenv.yaml",
                allowed_suffixes=(".yaml", ".yml"),
            )
        ):
            template_layer = TemplateLayerPresence.PRESENT
        return build_starter_manifest(
            StarterManifestSpec(
                name=request.name,
                template=request.template,
                profiles=selected_profiles,
                connection=request.connection,
                workspace_mount=request.workspace_mount,
                inference_mode=request.inference_mode,
                local_endpoint=request.local_endpoint,
                template_layer=template_layer,
            )
        )

    def _resolve_scaffold_target(
        self, project_root: str | Path, *, workspace_mount: WorkspaceMountMode
    ) -> tuple[Path, Path]:
        files = self._ports.files
        root = files.resolve_project_root(project_root)
        if not files.is_directory(root):
            raise ConfigError(f"project directory does not exist: {root}")
        if workspace_mount is WorkspaceMountMode.HOST and files.is_unsafe_host_workspace_root(root):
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
        request: ScaffoldProjectRequest,
    ) -> list[str]:
        if request.profiles is not None:
            return self.validate_starter_profiles(
                ValidateStarterProfilesRequest(
                    profiles=request.profiles,
                    project_root=root,
                    inference_mode=request.inference_mode,
                )
            )
        return self.starter_profiles(
            StarterProfilesRequest(
                template_name=template_name,
                project_root=root,
                extra_profiles=request.extra_profiles,
                excluded_profiles=request.excluded_profiles,
                inference_mode=request.inference_mode,
            )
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
        request: ScaffoldFileWriteRequest,
    ) -> ProjectSpec:
        created: list[Path] = []
        try:
            created = self._ports.files.write_scaffold_files(request)
            return self._ports.catalog.project(None, project_root=root)
        except Exception:
            if created:
                self._ports.files.remove_created(created)
            raise

    def scaffold_project(self, request: ScaffoldProjectRequest) -> ScaffoldResult:
        """Create reviewed project-owned sandbox configuration without overwriting.

        Validates conflicting profile options before resolving the target
        directory, then validates the project name, template, profiles and
        manifest in legacy order. Writes environment and manifest files
        exclusively, loads the project and removes files created by this attempt
        when loading fails.

        Args:
            request: Target directory, identity, template, profile and inference options.

        Returns:
            Scaffold result bound to the written manifest and environment layer.

        Raises:
            ConfigError: Options, directory, name, template, profiles, manifest or
                catalog validation failed.
            ConflictError: A manifest or environment layer already exists.
        """
        if request.profiles is not None and (request.extra_profiles or request.excluded_profiles):
            raise ConfigError(
                "profiles may not be combined with extra_profiles or excluded_profiles"
            )
        root, manifest_path = self._resolve_scaffold_target(
            request.project_root, workspace_mount=request.workspace_mount
        )
        project_name = values.validate_project_name(
            request.name if request.name is not None else derive_project_name(root)
        )
        template_name = self._resolve_template_name(root, request.template)
        final_profiles = self._select_scaffold_profiles(template_name, root, request)
        manifest = self.starter_manifest(
            StarterManifestRequest(
                name=project_name,
                template=template_name,
                connection=request.connection,
                workspace_mount=request.workspace_mount,
                project_root=root,
                profiles=final_profiles,
                inference_mode=request.inference_mode,
                local_endpoint=request.local_endpoint,
            )
        )
        config_dir, environment_path = self._require_environment_path(root, project_name)
        environment_data = starter_environment(
            StarterEnvironmentRequest(
                name=project_name,
                workspace_mount=request.workspace_mount,
                environment=starter_environment_variables(
                    request.local_endpoint, request.inference_mode
                ),
            )
        )
        unseeded_variables = unseeded_endpoint_variables(
            request.local_endpoint, request.inference_mode
        )
        loaded = self._write_and_load_project(
            root,
            ScaffoldFileWriteRequest(
                config_dir=config_dir,
                manifest_path=manifest_path,
                environment_path=environment_path,
                environment_data=environment_data,
                manifest_data=manifest,
            ),
        )
        return _scaffold_result(
            root,
            manifest_path,
            environment_path,
            loaded,
            unseeded_variables=unseeded_variables,
        )


def _scaffold_result(
    root: Path,
    manifest_path: Path,
    environment_path: Path,
    loaded: ProjectSpec,
    *,
    unseeded_variables: tuple[str, ...] = (),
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
        unseeded_variables=unseeded_variables,
    )
