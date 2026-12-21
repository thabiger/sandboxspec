"""File-backed OpenCode JSON reading, composition and private writing adapter.

Safety note: raw file text is scanned for credential token shapes before JSONC
rejection and strict JSON parsing; composition validates local-only inference
through pure domain rules.
"""

from __future__ import annotations

import json
from collections.abc import Mapping, Sequence
from pathlib import Path
from typing import Any, cast

from sandboxspec.adapters.config_files import load_json
from sandboxspec.domain.errors import CapabilityError
from sandboxspec.domain.opencode import (
    merge_json,
    prepare_composed_config,
    scan_for_secrets,
    validate_config_document,
    validate_config_reference,
)
from sandboxspec.services.ports import CatalogReferenceResolver
from sandboxspec.services.ports import OpenCodeStore as OpenCodeStorePort


class OpenCodeStore(OpenCodeStorePort):
    """Read, compose and validate project OpenCode JSON files through a resolver."""

    def __init__(self, catalog: CatalogReferenceResolver | None = None) -> None:
        """Bind composition to a trusted catalog reference resolver."""
        self._catalog = catalog

    def _require_catalog(self) -> CatalogReferenceResolver:
        if self._catalog is None:
            raise CapabilityError("OpenCode composition requires a catalog resolver")
        return self._catalog

    def _read_document(
        self,
        reference: str,
        *,
        project_root: str | Path | None,
    ) -> dict[str, object]:
        path = self._require_catalog().resolve_reference(
            reference,
            project_root=project_root,
            allowed_suffixes=(".json", ".jsonc"),
        )
        text = path.read_text(encoding="utf-8")
        scan_for_secrets(text, reference)
        validate_config_reference(path.suffix, reference)
        return validate_config_document(load_json(path), reference)

    def compose_config(
        self,
        files: Sequence[str],
        *,
        local_endpoint: str | None = None,
        inference_mode: str,
        project_root: str | Path | None = None,
        variables: Mapping[str, str] | None = None,
    ) -> dict[str, Any]:
        """Compose and validate native OpenCode JSON files.

        Provider ``settings`` string values may use strict ``${NAME}`` variables
        resolved from the project sbxenv mapping before validation.
        """
        composed: dict[str, object] = {}
        for reference in files:
            document = self._read_document(reference, project_root=project_root)
            composed = cast("dict[str, object]", merge_json(composed, document))
        prepared = prepare_composed_config(
            composed,
            local_endpoint=local_endpoint,
            inference_mode=inference_mode,
            variables=variables,
        )
        return cast("dict[str, Any]", prepared)

    def write_composed_config(self, path: str | Path, composed: Mapping[str, Any]) -> Path:
        """Write a private composed OpenCode JSON file."""
        return write_composed_config(path, composed)


def write_composed_config(path: str | Path, composed: Mapping[str, Any]) -> Path:
    """Write a private composed OpenCode JSON file."""
    target = Path(path)
    target.write_text(
        json.dumps(composed, indent=2, sort_keys=True) + "\n",
        encoding="utf-8",
    )
    target.chmod(0o600)
    return target
