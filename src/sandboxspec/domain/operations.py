"""Pure operation modes and typed execution options shared across layers.

Safety note: enum values replace boolean behavior flags so callers must state
the reviewed intent explicitly while preserving every legacy default.
"""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass
from enum import StrEnum
from pathlib import Path


class Confirmation(StrEnum):
    """Whether explicit operator confirmation accompanies a reviewed action.

    Security-relevant adapters block with :class:`SecurityBlock` unless the
    request carries ``CONFIRMED``; ``UNCONFIRMED`` never widens access.
    """

    CONFIRMED = "confirmed"
    UNCONFIRMED = "unconfirmed"


class NativePlanApproval(StrEnum):
    """Whether a reviewed native environment plan is approved for native force.

    ``APPROVED`` is set only after the exact reviewed plan is bound to the
    automation plan hash; it adds native ``--force`` and is never a default.
    """

    APPROVED = "approved"
    UNAPPROVED = "unapproved"


class ProvisionMode(StrEnum):
    """Whether provisioning creates a new sandbox or resumes commissioning."""

    CREATE = "create"
    RESUME = "resume"


class CommandFailureMode(StrEnum):
    """How native argv execution reacts to a non-zero exit status.

    ``RAISE`` raises :class:`RuntimeFailure`; ``RETURN`` returns the captured
    result so callers can inspect or tolerate a failed probe.
    """

    RAISE = "raise"
    RETURN = "return"


class LockWaitMode(StrEnum):
    """Whether exclusive lock acquisition waits for an existing holder.

    ``BLOCKING`` waits until the lock is free; ``NONBLOCKING`` fails immediately
    with :class:`RuntimeFailure` when another holder owns the lock.
    """

    BLOCKING = "blocking"
    NONBLOCKING = "nonblocking"


class ReferenceExistence(StrEnum):
    """Whether resolving a configuration reference requires an existing file.

    ``REQUIRED`` rejects a missing file with :class:`ConfigError`; ``OPTIONAL``
    resolves a contained path without checking that it exists yet.
    """

    REQUIRED = "required"
    OPTIONAL = "optional"


class WorkspaceMountMode(StrEnum):
    """Reviewed workspace mount mode for contracts, backups and scaffolding."""

    NONE = "none"
    HOST = "host"


class ManagedServiceSelection(StrEnum):
    """Whether a connection request explicitly selects the managed service.

    ``SELECTED`` forces the managed service plan even when the project default
    connection strategy is desktop SSH; ``PROJECT_DEFAULT`` follows the project.
    """

    SELECTED = "selected"
    PROJECT_DEFAULT = "project-default"


class UnverifiedBackupAcknowledgement(StrEnum):
    """Whether removal acknowledges unverified backup safety warnings.

    ``ACKNOWLEDGED`` bypasses only the backup safety gate; removal still requires
    explicit confirmation at the native boundary. Any unacknowledged warning
    blocks with :class:`SecurityBlock`.
    """

    ACKNOWLEDGED = "acknowledged"
    NOT_ACKNOWLEDGED = "not-acknowledged"


class UserConfigSeedMode(StrEnum):
    """Whether seeding user configuration overwrites existing files.

    ``OVERWRITE`` replaces existing allowlisted files; ``REFUSE_EXISTING``
    raises :class:`ConflictError` before copying any file.
    """

    OVERWRITE = "overwrite"
    REFUSE_EXISTING = "refuse-existing"


class RuleTemplateMode(StrEnum):
    """Whether a network rule destination may use strict template variables."""

    ALLOWED = "allowed"
    FORBIDDEN = "forbidden"


class WhitespaceHandling(StrEnum):
    """Whether destination parsing strips surrounding whitespace."""

    STRIP = "strip"
    PRESERVE = "preserve"


class TemplateLayerPresence(StrEnum):
    """Whether a template-specific native environment layer exists.

    Presence includes the dedicated layer between base and project layers in
    generated starter manifests; non-base templates without it omit the layer.
    """

    PRESENT = "present"
    ABSENT = "absent"


class ReceiptAdoptionMode(StrEnum):
    """Whether managed rule adoption requires the absence of an existing receipt.

    ``WITHOUT_RECEIPT_ONLY`` adopts matching native rules only for a context
    without an ownership receipt; ``ANY_RECEIPT`` always adopts observed matches.
    """

    WITHOUT_RECEIPT_ONLY = "without-receipt-only"
    ANY_RECEIPT = "any-receipt"


class DuplicateOriginPolicy(StrEnum):
    """Whether duplicate rule origins are recorded while composing profiles.

    ``RECORD`` appends the duplicate source origin to existing origin metadata;
    ``SKIP`` leaves the first recorded origin unchanged.
    """

    RECORD = "record"
    SKIP = "skip"


@dataclass(frozen=True)
class CommandOptions:
    """Options controlling one trusted native argv execution.

    The defaults match the legacy runner contract: use the runner timeout,
    raise :class:`RuntimeFailure` on non-zero exit, inherit the process cwd and
    environment and pass no standard input.

    Args:
        timeout: Per-command timeout in seconds, or None for the runner default.
        failure_mode: Whether non-zero exit raises or returns the result.
        cwd: Optional host working directory.
        env: Optional environment additions merged over the trusted base env.
        input_text: Optional standard input text forwarded to the process.
    """

    timeout: float | None = None
    failure_mode: CommandFailureMode = CommandFailureMode.RAISE
    cwd: str | Path | None = None
    env: Mapping[str, str] | None = None
    input_text: str | None = None
