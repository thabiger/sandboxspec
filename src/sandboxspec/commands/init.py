"""Scaffold project-owned sandbox configuration from the catalog."""

from __future__ import annotations

from collections.abc import Sequence

from sandboxspec import cli, scaffold


def main(argv: Sequence[str] | None = None) -> int:
    """Run the project scaffold command."""
    return scaffold.main(argv)


if __name__ == "__main__":
    raise SystemExit(cli.run_cli(main))
