"""Shared test helpers for typed catalog repository access."""

from __future__ import annotations

from pathlib import Path

from sandboxspec import config
from sandboxspec.adapters.catalog_repository import CatalogRepository


def repository(
    repo_root: str | Path,
    *,
    settings: config.AppSettings | None = None,
) -> CatalogRepository:
    """Return a catalog repository bound to explicit or active settings."""
    resolved = settings if settings is not None else config.current_settings()
    return CatalogRepository(repo_root, settings=resolved)
