"""Read-only native capability discovery. Never mutates host or guest state."""

from __future__ import annotations

import argparse
import json
import logging
from collections.abc import Sequence
from typing import Any

from sandboxspec import cli
from sandboxspec.adapters.native_runner import CommandResult, Runner, display_argv
from sandboxspec.adapters.state_store import StateStore, utc_now
from sandboxspec.domain.errors import CapabilityError
from sandboxspec.domain.secrets import redact_text

logger = logging.getLogger(__name__)

COMMANDS: tuple[tuple[str, ...], ...] = (
    ("uname", "-m"),
    ("sw_vers",),
    ("sbx", "version"),
    ("sbx", "daemon", "status"),
    ("sbx", "settings", "ls", "--format", "json"),
    ("sbx", "env", "--help"),
    ("sbx", "env", "plan", "--help"),
    ("sbx", "env", "create", "--help"),
    ("sbx", "policy", "--help"),
    ("sbx", "policy", "ls", "--json"),
    ("sbx", "secret", "--help"),
    ("sbx", "port", "publish", "--help"),
    ("sbx", "ls", "--format", "json"),
    ("ssh", "-V"),
    ("code", "--version"),
    ("opencode", "--version"),
)


def _redact_json(value: Any) -> Any:
    if isinstance(value, dict):
        redacted: dict[str, Any] = {}
        for key, child in value.items():
            if key.lower() in {"value", "secret", "placeholder", "password", "token"}:
                redacted[key] = "<redacted>"
            else:
                redacted[key] = _redact_json(child)
        return redacted
    if isinstance(value, list):
        return [_redact_json(item) for item in value]
    if isinstance(value, str):
        return redact_text(value)
    return value


def _parse_maybe_json(result: CommandResult) -> Any:
    text = result.stdout.strip()
    if not text or text[0] not in "[{":
        return None
    try:
        return json.loads(text)
    except json.JSONDecodeError:
        return None


def discover(runner: Runner, *, state: StateStore | None = None) -> dict[str, Any]:
    """Collect read-only native capability evidence.

    Args:
        runner: Trusted native command runner.
        state: Optional state store whose injected clock timestamps the evidence.
    """
    records: list[dict[str, Any]] = []
    for argv in COMMANDS:
        try:
            result = runner.run(argv, check=False, timeout=60)
        except CapabilityError as exc:
            # Probe unavailability is part of the evidence result; keep the
            # default CLI result stdout-only while retaining a redacted log.
            logger.info(
                "capability probe unavailable: argv=%s error=%s",
                display_argv(argv),
                redact_text(str(exc)),
            )
            records.append({"argv": list(argv), "status": "unavailable", "error": str(exc)})
            continue
        record: dict[str, Any] = {
            "argv": list(argv),
            "returncode": result.returncode,
            "stdout": redact_text(result.stdout)[:20000],
            "stderr": redact_text(result.stderr)[:5000],
        }
        parsed = _parse_maybe_json(result)
        if parsed is not None:
            record["parsed"] = _redact_json(parsed)
        records.append(record)
    timestamp = state.now() if state is not None else utc_now(cli.current_settings().clock)
    return {"at": timestamp, "read_only": True, "commands": records}


@cli.settings_bound
def main(argv: Sequence[str] | None = None) -> int:
    """Write discovery evidence without mutating native state."""
    parser = argparse.ArgumentParser(prog="discover.py")
    parser.parse_args(argv)
    state = cli.build_state()
    runner = cli.build_runner()
    evidence = discover(runner, state=state)
    name = f"discover-{state.now().replace(':', '')}.json"
    path = state.write_evidence(name, evidence)
    logger.info(
        "discovery evidence written: path=%s commands=%d",
        path,
        len(evidence["commands"]),
    )
    print(f"Read-only discovery evidence written to {path}")
    for record in evidence["commands"]:
        status = record.get("returncode", record.get("status", "?"))
        print(f"  {status:>3}  {display_argv(record['argv'])}")
    print("\nNo settings, policies, secrets, sandboxes or sessions were changed.")
    return 0


if __name__ == "__main__":
    raise SystemExit(cli.run_cli(main))
