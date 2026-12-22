"""Compatibility facade for the provision command."""

from __future__ import annotations

from sandboxspec.entrypoints.commands.provision import main, main_apply, main_plan

__all__ = ["main", "main_apply", "main_plan"]
