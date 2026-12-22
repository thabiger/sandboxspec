"""Read-only verification CLI."""

from __future__ import annotations

import argparse
import logging
from collections.abc import Sequence

from sandboxspec import bootstrap
from sandboxspec.entrypoints import presentation
from sandboxspec.entrypoints.cli import ExitCode, run_cli, settings_bound

logger = logging.getLogger(__name__)


@settings_bound
def main(argv: Sequence[str] | None = None) -> int:
    """Run read-only project verification and write evidence."""
    app = bootstrap.current_app()
    parser = argparse.ArgumentParser(prog="verify.py")
    parser.add_argument("--project", default=app.project_from_environment())
    args = parser.parse_args(argv)
    context = app.project_context(args.project)
    service = bootstrap.build_verify_project_service(context)
    report = service.verify(context)
    print(presentation.format_report(report))
    timestamp = context.state.now()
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
    return int(ExitCode.CONFLICT_OR_DRIFT) if report.failed else 0


if __name__ == "__main__":
    raise SystemExit(run_cli(main))
