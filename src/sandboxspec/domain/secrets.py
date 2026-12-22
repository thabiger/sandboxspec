"""Canonical credential patterns, output redaction and secret-shape detection.

All credential regexes live in one named catalog so each call site keeps its
reviewed detection set without duplicating expressions. Detection is
conservative and never returns matched values.
"""

from __future__ import annotations

import re
import shlex
from collections.abc import Sequence
from dataclasses import dataclass

_REDACTED = "<redacted>"


@dataclass(frozen=True)
class CredentialPattern:
    """One named regex in the canonical credential pattern catalog."""

    name: str
    regex: re.Pattern[str]


CREDENTIAL_PATTERNS: tuple[CredentialPattern, ...] = (
    CredentialPattern("sbx_cloud_secret", re.compile(r"sbx-cs-[A-Za-z0-9_-]{8,}")),
    CredentialPattern("opencode_secret", re.compile(r"oc_sk_[A-Za-z0-9._-]{8,}")),
    CredentialPattern("sk_token", re.compile(r"sk-[A-Za-z0-9_-]{16,}")),
    CredentialPattern("github_token", re.compile(r"gh[pousr]_[A-Za-z0-9]{20,}")),
    CredentialPattern("private_key", re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----")),
    CredentialPattern(
        "authorization_bearer", re.compile(r"(?i)(authorization\s*:\s*bearer\s+)\S+")
    ),
    CredentialPattern("x_api_key", re.compile(r"(?i)(x-api-key\s*:\s*)\S+")),
    CredentialPattern("password", re.compile(r"(?i)(password\s*[=:]\s*)\S+")),
)

_PATTERNS_BY_NAME = {entry.name: entry.regex for entry in CREDENTIAL_PATTERNS}


def _select_patterns(*names: str) -> tuple[re.Pattern[str], ...]:
    return tuple(_PATTERNS_BY_NAME[name] for name in names)


# Each call site retains its historical effective pattern set. Redaction has
# always covered token shapes plus header/password forms; security detection
# has covered token shapes plus private-key markers; OpenCode detection has
# covered token shapes only.
_REDACTION_PATTERNS = _select_patterns(
    "sbx_cloud_secret",
    "opencode_secret",
    "sk_token",
    "github_token",
    "authorization_bearer",
    "x_api_key",
    "password",
)
_SECURITY_DETECTION_PATTERNS = _select_patterns(
    "sbx_cloud_secret",
    "opencode_secret",
    "sk_token",
    "github_token",
    "private_key",
)
_OPENCODE_DETECTION_PATTERNS = _select_patterns(
    "sbx_cloud_secret",
    "opencode_secret",
    "sk_token",
    "github_token",
)


def redact_text(value: str) -> str:
    """Redact common credential shapes from text intended for output."""
    text = value
    for pattern in _REDACTION_PATTERNS:
        text = (
            pattern.sub(lambda match: match.group(1) + _REDACTED, text)
            if pattern.groups
            else pattern.sub(_REDACTED, text)
        )
    return text


def display_argv(argv: Sequence[str]) -> str:
    """Return a redacted, shell-quoted rendering for human review only."""
    return redact_text(shlex.join(list(argv)))


def contains_secret_shape(text: str) -> bool:
    """Return whether text contains a token or private-key credential shape."""
    return any(pattern.search(text) for pattern in _SECURITY_DETECTION_PATTERNS)


def contains_token_shape(text: str) -> bool:
    """Return whether text contains a token credential shape.

    Private-key markers are deliberately excluded from OpenCode scanning;
    do not widen this check without a separate change.
    """
    return any(pattern.search(text) for pattern in _OPENCODE_DETECTION_PATTERNS)
