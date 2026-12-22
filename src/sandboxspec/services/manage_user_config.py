"""Locate and seed user host configuration overrides.

Safety note: seeding refuses existing user files unless explicitly forced,
never overwrites without confirmation, copies only the allowlisted shipped
files and leaves their private permissions to the workspace file gateway.
"""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path

from sandboxspec.domain.errors import ConfigError, ConflictError
from sandboxspec.domain.operations import UserConfigSeedMode
from sandboxspec.services.ports import WorkspaceFilesGateway

_USER_FILES = ("platform.yaml",)


@dataclass(frozen=True)
class UserConfigLocation:
    """Located user configuration directory and whether it exists."""

    root: Path
    exists: bool


@dataclass(frozen=True)
class ManageUserConfigPorts:
    """Workspace file, catalog and user-config root ports for user configuration."""

    files: WorkspaceFilesGateway
    catalog_root: Path | None
    user_config_root: Path


class ManageUserConfigService:
    """Locate the user configuration directory and seed shipped overrides."""

    def __init__(self, ports: ManageUserConfigPorts) -> None:
        """Bind user configuration management to workspace file and root ports."""
        self._ports = ports
        self._catalog_root = None if ports.catalog_root is None else Path(ports.catalog_root)
        self._user_config_root = Path(ports.user_config_root)

    @property
    def user_config_root(self) -> Path:
        """Return the resolved user configuration directory path."""
        return self._user_config_root

    def locate(self) -> UserConfigLocation:
        """Return the user configuration directory and whether it exists."""
        return UserConfigLocation(
            root=self._user_config_root,
            exists=self._ports.files.is_directory(self._user_config_root),
        )

    def seed(self, *, mode: UserConfigSeedMode) -> list[Path]:
        """Seed allowlisted user configuration files from the catalog.

        Args:
            mode: Overwrite existing files or refuse existing targets.

        Returns:
            Created or overwritten target paths in allowlisted order.

        Raises:
            ConfigError: The catalog root or a shipped source file is missing.
            ConflictError: A target exists and ``mode`` is refuse-existing.

        Side effects:
            Copies shipped configuration files to private user targets.
        """
        if self._catalog_root is None:
            raise ConfigError("catalog root is required to seed user configuration")
        catalog = self._catalog_root
        user_root = self._user_config_root
        targets = [
            (user_root / relative, catalog / "config" / relative) for relative in _USER_FILES
        ]
        for target, _source in targets:
            if self._ports.files.path_exists(target) and mode is not UserConfigSeedMode.OVERWRITE:
                raise ConflictError(
                    f"user configuration file already exists: {target} (use --force to overwrite)"
                )
        created: list[Path] = []
        for target, source in targets:
            self._ports.files.copy_config_file(source, target)
            created.append(target)
        return created


UserConfigService = ManageUserConfigService
