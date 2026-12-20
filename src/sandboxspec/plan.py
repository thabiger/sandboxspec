"""Shared plan model: reviewed text plus a deterministic digest."""

from __future__ import annotations

import hashlib
from collections.abc import Sequence
from dataclasses import dataclass


def digest_for(*parts: object) -> str:
    """Return a deterministic digest over ordered plan inputs."""
    digest = hashlib.sha256()
    for part in parts:
        digest.update(str(part).encode("utf-8"))
        digest.update(b"\x00")
    return digest.hexdigest()


@dataclass(frozen=True)
class Plan:
    """A reviewed plan bound to one deterministic confirmation hash."""

    title: str
    body: str
    digest: str

    @classmethod
    def build(cls, title: str, lines: Sequence[str], *fingerprint_inputs: object) -> Plan:
        """Build a plan body and deterministic confirmation digest."""
        body = "\n".join(lines)
        return cls(
            title=title,
            body=body,
            digest=digest_for(title, body, *fingerprint_inputs),
        )
