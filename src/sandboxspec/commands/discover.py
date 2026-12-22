"""Read-only native capability discovery. Never mutates host or guest state."""

from __future__ import annotations

import argparse
import logging
from collections.abc import Mapping, Sequence
from typing import Any, cast

from sandboxspec import bootstrap, cli
from sandboxspec.entrypoints import presentation
from sandboxspec.services.discover_capabilities import (
    COMMANDS,
    DiscoverCapabilitiesService,
)
from sandboxspec.services.ports import CommandRunner, StateRepository

logger = logging.getLogger(__name__)

__all__ = ["COMMANDS", "discover", "main"]


def discover(runner: CommandRunner, *, state: StateRepository | None = None) -> dict[str, Any]:
    """Collect read-only native capability evidence.

    Args:
        runner: Trusted native command runner.
        state: Optional state store whose injected clock timestamps the evidence.
    """
    clock = cli.current_settings().clock if state is None else None
    service = DiscoverCapabilitiesService(
        bootstrap.build_capability_probe(runner),
        state=state,
        clock=clock,
    )
    return service.discover()


@cli.settings_bound
def main(argv: Sequence[str] | None = None) -> int:
    """Write discovery evidence without mutating native state."""
    parser = argparse.ArgumentParser(prog="discover.py")
    parser.parse_args(argv)
    state = cli.build_state()
    runner = cli.build_runner()
    service = bootstrap.build_discover_capabilities_service(runner=runner, state=state)
    evidence = service.discover()
    name = f"discover-{state.now().replace(':', '')}.json"
    path = state.write_evidence(name, evidence)
    commands = cast(Sequence[Mapping[str, object]], evidence["commands"])
    logger.info(
        "discovery evidence written: path=%s commands=%d",
        path,
        len(commands),
    )
    for line in presentation.format_discover_evidence_lines(path, commands):
        print(line)
    return 0


if __name__ == "__main__":
    raise SystemExit(cli.run_cli(main))
