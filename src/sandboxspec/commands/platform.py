"""Compatibility facade for the host baseline command."""

from __future__ import annotations

from sandboxspec.entrypoints.commands.host import main, main_apply, main_check, main_plan

__all__ = ["main", "main_apply", "main_check", "main_plan"]
