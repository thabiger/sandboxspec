"""Compatibility facade for the reconcile command."""

from __future__ import annotations

from sandboxspec.entrypoints.commands.reconcile import main, main_apply

__all__ = ["main", "main_apply"]
