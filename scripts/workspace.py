"""Installed entry point for the cwd-oriented ai-workspace command."""

from __future__ import annotations

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from collections.abc import Sequence

from lib import app, cli


def main(argv: Sequence[str] | None = None) -> int:
    """Run the shared command dispatcher."""
    return app.main(argv)


if __name__ == "__main__":
    raise SystemExit(cli.run_cli(main))
