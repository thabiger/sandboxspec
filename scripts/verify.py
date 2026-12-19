"""Read-only verification CLI."""

from __future__ import annotations

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import argparse
from collections.abc import Sequence

from lib import cli
from lib import verify as verify_service
from lib.state import utc_now


def main(argv: Sequence[str] | None = None) -> int:
    """Run read-only project verification and write evidence."""
    parser = argparse.ArgumentParser(prog="verify.py")
    parser.add_argument("--project", default=cli.project_from_environment())
    args = parser.parse_args(argv)
    context = cli.project_context(args.project)
    report = verify_service.verify_project(context)
    print(verify_service.format_report(report))
    path = context.state.write_evidence(
        f"verify-{context.project['name']}-{utc_now().replace(':', '')}.json",
        {
            "project": report.project,
            "at": utc_now(),
            "checks": [check.__dict__ for check in report.checks],
            "warnings": report.warnings,
        },
    )
    print(f"Evidence: {path}")
    return 5 if report.failed else 0


if __name__ == "__main__":
    raise SystemExit(cli.run_cli(main))
