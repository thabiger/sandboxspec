"""`make plan`: host baseline plan without PROJECT, project plan with PROJECT."""

from __future__ import annotations

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from lib import cli
from scripts import platform, provision


def main() -> int:
    """Print the reviewed host or project plan."""
    project = cli.project_from_environment()
    if project:
        return provision.main_plan(project)
    return platform.main_plan([])


if __name__ == "__main__":
    raise SystemExit(cli.run_cli(lambda _argv: main()))
