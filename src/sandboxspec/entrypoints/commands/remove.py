"""Backup-gated, explicitly confirmed native project removal."""

from __future__ import annotations

import argparse
import logging
from collections.abc import Sequence

from sandboxspec import bootstrap
from sandboxspec.entrypoints import presentation
from sandboxspec.entrypoints.cli import run_cli, settings_bound

logger = logging.getLogger(__name__)


@settings_bound
def main(argv: Sequence[str] | None = None) -> int:
    """Confirm and execute backup-gated project removal."""
    app = bootstrap.current_app()
    parser = argparse.ArgumentParser(prog="remove.py")
    parser.add_argument("--project", default=app.project_from_environment())
    parser.add_argument("--acknowledge-unverified", action="store_true")
    parser.add_argument("--confirm-hash")
    args = parser.parse_args(argv)
    context = app.project_context(args.project)
    service = bootstrap.build_remove_project_service(context)
    inspection = service.inspect(context)
    for finding in inspection.warnings:
        print(f"WARNING: {finding.display()}")
    data = service.plan(
        context,
        inspection,
        acknowledge_unverified=args.acknowledge_unverified,
    )
    reviewed = presentation.build_remove_plan(data)
    presentation.print_plan(reviewed.title, reviewed.body, digest=reviewed.digest)
    presentation.require_confirmation(
        digest=reviewed.digest,
        provided_hash=args.confirm_hash,
        prompt="Destroy this sandbox? This cannot be undone without the backup.",
        typed_value=f"{data.name}:{data.sandbox.id}",
    )
    result = service.remove(context, data)
    logger.info(
        "removed project sandbox: project=%s sandbox_id=%s",
        result.project,
        result.sandbox_id,
    )
    print(f"\nRemoved {result.project}. Backups and audit evidence were retained.")
    return 0


if __name__ == "__main__":
    raise SystemExit(run_cli(main))
