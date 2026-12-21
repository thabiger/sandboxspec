"""Pure OpenCode JSON merge rules shared by composition and guest deployment."""

from __future__ import annotations

from typing import cast


def merge_json(base: object, override: object) -> object:
    """Recursively merge JSON objects while arrays and scalars replace."""
    if isinstance(base, dict) and isinstance(override, dict):
        base_map = cast("dict[object, object]", base)
        override_map = cast("dict[object, object]", override)
        merged = dict(base_map)
        for key, value in override_map.items():
            if key in merged:
                merged[key] = merge_json(merged[key], value)
            else:
                merged[key] = value
        return merged
    return override
