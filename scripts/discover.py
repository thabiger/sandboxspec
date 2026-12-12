"""Read-only native capability discovery. Never mutates host or guest state."""

from __future__ import annotations

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import argparse
import json
from collections.abc import Sequence
from typing import Any

from lib import cli
from lib.errors import CapabilityError
from lib.runner import CommandResult, Runner, display_argv, redact_text
from lib.state import utc_now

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


def discover(runner: Runner) -> dict[str, Any]:
    """Collect read-only native capability evidence."""
    records: list[dict[str, Any]] = []
    for argv in COMMANDS:
        try:
            result = runner.run(argv, check=False, timeout=60)
        except CapabilityError as exc:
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
    return {"at": utc_now(), "read_only": True, "commands": records}


def main(argv: Sequence[str] | None = None) -> int:
    """Write discovery evidence without mutating native state."""
    parser = argparse.ArgumentParser(prog="discover.py")
    parser.parse_args(argv)
    state = cli.build_state()
    runner = cli.build_runner()
    evidence = discover(runner)
    name = f"discover-{utc_now().replace(':', '')}.json"
    path = state.write_evidence(name, evidence)
    print(f"Read-only discovery evidence written to {path}")
    for record in evidence["commands"]:
        status = record.get("returncode", record.get("status", "?"))
        print(f"  {status:>3}  {display_argv(record['argv'])}")
    print("\nNo settings, policies, secrets, sandboxes or sessions were changed.")
    return 0


if __name__ == "__main__":
    raise SystemExit(cli.run_cli(main))
