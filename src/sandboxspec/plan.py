"""Compatibility shim re-exporting the plan model from the domain layer."""

from __future__ import annotations

from sandboxspec.domain.plan import Plan, digest_for

__all__ = ["Plan", "digest_for"]
