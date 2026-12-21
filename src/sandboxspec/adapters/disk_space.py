"""Filesystem free-space adapter for provisioning preflight checks."""

from __future__ import annotations

import shutil
from pathlib import Path

from sandboxspec.services.ports import DiskSpaceProbe


class FilesystemDiskSpace:
    """Measure available filesystem space through the operating system report."""

    def free_gib(self, path: str | Path) -> float:
        """Return available filesystem space in gibibytes for a path."""
        usage = shutil.disk_usage(path)
        return usage.free / (1024**3)


__all__ = ["DiskSpaceProbe", "FilesystemDiskSpace"]
