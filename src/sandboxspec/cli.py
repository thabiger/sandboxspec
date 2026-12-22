"""CLI contract compatibility facade for CLI error mapping and test hooks.

The implementation lives in :mod:`sandboxspec.entrypoints.cli`. This module
remains only for CLI contract tests that call ``run_cli``, inspect
``ExitCode``, or monkeypatch the two legacy hooks ``build_runner`` and
``catalog_root``. Target code must import the entry point or bootstrap instead.
"""

from __future__ import annotations

from pathlib import Path

from sandboxspec import bootstrap
from sandboxspec.entrypoints.cli import ExitCode, run_cli
from sandboxspec.services.ports import CommandRunner


def build_runner() -> CommandRunner:
    """Return the default trusted runner from the active settings snapshot."""
    return bootstrap.build_runner()


def catalog_root() -> Path:
    """Return the default catalog root from the active settings snapshot."""
    return bootstrap.catalog_root()


# Stored identity markers let the CLI bridge distinguish these defaults from
# genuine test monkeypatches while still observing bootstrap-level patches.
_DEFAULT_BUILD_RUNNER = build_runner
_DEFAULT_CATALOG_ROOT = catalog_root

__all__ = ["ExitCode", "build_runner", "catalog_root", "run_cli"]
