"""`make apply`: host baseline without PROJECT, reconciliation with PROJECT."""

from __future__ import annotations

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import argparse

from lib import cli
from scripts import platform, reconcile


def main(argv: list[str] | None = None) -> int:
    """Apply the reviewed host or project plan."""
    parser = argparse.ArgumentParser(prog="apply.py")
    parser.add_argument("--confirm-hash")
    args = parser.parse_args(argv)
    project = cli.project_from_environment()
    if project:
        return reconcile.main_apply(project, confirm_hash=args.confirm_hash)
    return platform.main_apply(["--confirm-hash", args.confirm_hash] if args.confirm_hash else [])


if __name__ == "__main__":
    raise SystemExit(cli.run_cli(main))
