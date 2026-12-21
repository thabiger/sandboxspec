"""Read-only verification CLI."""

from __future__ import annotations

import argparse
import logging
from collections.abc import Sequence

from sandboxspec import cli
from sandboxspec import verify as verify_service
from sandboxspec.adapters.state_store import utc_now

logger = logging.getLogger(__name__)


@cli.settings_bound
def main(argv: Sequence[str] | None = None) -> int:
    """Run read-only project verification and write evidence."""
    parser = argparse.ArgumentParser(prog="verify.py")
    parser.add_argument("--project", default=cli.project_from_environment())
    args = parser.parse_args(argv)
    context = cli.project_context(args.project)
    report = verify_service.verify_project(context)
    print(verify_service.format_report(report))
    timestamp = utc_now(context.state.clock)
    path = context.state.write_evidence(
        f"verify-{context.project.name}-{timestamp.replace(':', '')}.json",
        {
            "project": report.project,
            "at": timestamp,
            "checks": [check.__dict__ for check in report.checks],
            "warnings": report.warnings,
        },
    )
    print(f"Evidence: {path}")
    logger.info(
        "verification evidence written: project=%s failed=%s path=%s",
        report.project,
        report.failed,
        path,
    )
    return int(cli.ExitCode.CONFLICT_OR_DRIFT) if report.failed else 0


if __name__ == "__main__":
    raise SystemExit(cli.run_cli(main))
