"""Workspace file adapter: project path resolution, glob matching and scaffold writes.

Safety note: detection glob matches must resolve within the project root, and
scaffold documents are created exclusively so existing files are never
overwritten; partial writes are removed when a later write fails.
"""

from __future__ import annotations

from collections.abc import Sequence
from pathlib import Path

import yaml

from sandboxspec.domain import values
from sandboxspec.domain.errors import ConfigError
from sandboxspec.services.ports import ScaffoldFileWriteRequest

_MANIFEST_HEADER = (
    "# Project-owned sandbox composition; reviewed catalog layers are\n"
    "# referenced with catalog: prefixes and local files live beside this manifest.\n"
)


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


class WorkspaceFiles:
    """File-backed workspace path resolution, pattern matching and scaffold writes."""

    def resolve_project_root(self, directory: str | Path) -> Path:
        """Resolve a project directory argument to an absolute path."""
        return Path(directory).expanduser().resolve()

    def is_directory(self, path: str | Path) -> bool:
        """Return whether a path is an existing directory."""
        return Path(path).is_dir()

    def is_file(self, path: str | Path) -> bool:
        """Return whether a path is an existing regular file."""
        return Path(path).is_file()

    def is_unsafe_host_workspace_root(self, root: str | Path) -> bool:
        """Return whether a host workspace root mounts filesystem root or home."""
        return Path(root).resolve() in {Path("/"), Path.home().resolve()}

    def path_exists(self, path: str | Path) -> bool:
        """Return whether a filesystem path exists."""
        return Path(path).exists()

    def workspace_config_dir(self, project_root: str | Path) -> Path:
        """Return the project-owned sandbox configuration directory."""
        return values.workspace_config_dir(project_root)

    def workspace_manifest_path(self, project_root: str | Path) -> Path:
        """Return the project-owned workspace manifest path."""
        return values.workspace_manifest_path(project_root)

    def match_patterns(self, project_root: str | Path, patterns: Sequence[str]) -> tuple[str, ...]:
        """Return detection patterns matched by files under the project root."""
        root = Path(project_root).resolve()
        return tuple(pattern for pattern in patterns if _pattern_matches(root, pattern))

    def write_scaffold_files(self, request: ScaffoldFileWriteRequest) -> list[Path]:
        """Write reviewed scaffold documents exclusively and return created paths.

        Args:
            request: Validated configuration paths and YAML-compatible documents.

        Returns:
            Created environment and manifest paths in creation order.

        Raises:
            FileExistsError: A target path already exists.
            OSError: The configuration directory or a target file cannot be written.

        Side effects:
            Creates the configuration directory, writes both files and removes
            any created file again when a later write fails.
        """
        directory = Path(request.config_dir)
        manifest = Path(request.manifest_path)
        environment = Path(request.environment_path)
        directory.mkdir(parents=True, exist_ok=True, mode=0o755)
        created: list[Path] = []
        try:
            with environment.open("x", encoding="utf-8") as handle:
                handle.write(yaml.safe_dump(dict(request.environment_data), sort_keys=False))
            created.append(environment)
            with manifest.open("x", encoding="utf-8") as handle:
                handle.write(_MANIFEST_HEADER)
                handle.write(yaml.safe_dump(dict(request.manifest_data), sort_keys=False))
            created.append(manifest)
        except Exception:
            self.remove_created(created)
            raise
        return created

    def remove_created(self, paths: Sequence[str | Path]) -> None:
        """Remove previously created scaffold files in reverse order."""
        for path in reversed(list(paths)):
            Path(path).unlink(missing_ok=True)

    def copy_config_file(self, source: str | Path, target: str | Path) -> None:
        """Copy a shipped configuration file to a private target path.

        Raises:
            ConfigError: The shipped source file is missing.
        """
        source_path = Path(source)
        target_path = Path(target)
        if not source_path.is_file():
            raise ConfigError(f"shipped catalog file is missing: {source_path}")
        target_path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        target_path.write_text(source_path.read_text(encoding="utf-8"), encoding="utf-8")
        target_path.chmod(0o600)
