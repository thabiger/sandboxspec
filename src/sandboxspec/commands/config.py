"""Seed and locate user host configuration overrides."""

from __future__ import annotations

import argparse
import json
from collections.abc import Sequence
from pathlib import Path
from urllib.parse import urlparse

import yaml

from sandboxspec import cli, config
from sandboxspec.errors import ConfigError, ConflictError

_USER_FILES = (
    "platform.yaml",
    "opencode/local.json",
    "profiles/local-llm.yaml",
)


def _normalize_endpoint(endpoint: str) -> tuple[str, str]:
    parsed = urlparse(endpoint)
    if parsed.scheme not in {"http", "https"} or not parsed.hostname:
        raise ConfigError("--endpoint must be an absolute http(s) URL")
    if parsed.username or parsed.password:
        raise ConfigError("--endpoint must not embed credentials")
    port = parsed.port or (443 if parsed.scheme == "https" else 80)
    host = f"[{parsed.hostname}]" if ":" in parsed.hostname else parsed.hostname
    return endpoint, f"{host}:{port}"


def _render_user_file(relative: str, source: Path, *, endpoint: tuple[str, str] | None) -> str:
    if endpoint is None:
        return source.read_text(encoding="utf-8")
    url, destination = endpoint
    if relative == "platform.yaml":
        document = config.load_yaml(source)
        document.setdefault("inference", {}).setdefault("local", {})["endpoint"] = url
        return yaml.safe_dump(document, sort_keys=False)
    if relative == "opencode/local.json":
        document = config.load_json(source)
        document["providers"]["local"]["settings"]["baseURL"] = url
        return json.dumps(document, indent=2, sort_keys=False) + "\n"
    if relative == "profiles/local-llm.yaml":
        document = config.load_yaml(source)
        document["sbx"]["policy"]["allow"]["network"][0]["destination"] = destination
        return yaml.safe_dump(document, sort_keys=False)
    return source.read_text(encoding="utf-8")


def _seed_user_config(catalog: Path, *, endpoint: str | None, force: bool) -> list[Path]:
    parsed_endpoint = _normalize_endpoint(endpoint) if endpoint is not None else None
    user_root = config.user_config_root()
    targets = [(relative, user_root / relative, catalog / "config" / relative) for relative in _USER_FILES]
    for _relative, target, _source in targets:
        if target.exists() and not force:
            raise ConflictError(f"user configuration file already exists: {target} (use --force to overwrite)")
    created: list[Path] = []
    for relative, target, source in targets:
        if not source.is_file():
            raise ConfigError(f"shipped catalog file is missing: {source}")
        target.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        target.write_text(
            _render_user_file(relative, source, endpoint=parsed_endpoint),
            encoding="utf-8",
        )
        target.chmod(0o600)
        created.append(target)
    return created


def main(argv: Sequence[str] | None = None) -> int:
    """Run the ``sandboxspec config`` subcommands."""
    parser = argparse.ArgumentParser(prog="sandboxspec config")
    commands = parser.add_subparsers(dest="command", required=True)
    init_parser = commands.add_parser("init", help="seed user host configuration files from the catalog")
    init_parser.add_argument("--endpoint", help="local inference endpoint applied consistently to seeded files")
    init_parser.add_argument("--force", action="store_true", help="overwrite existing user configuration files")
    commands.add_parser("path", help="print the user configuration directory")
    args = parser.parse_args(argv)
    if args.command == "path":
        root = config.user_config_root()
        print(root)
        print(f"exists: {'yes' if root.is_dir() else 'no'}")
        return 0
    created = _seed_user_config(cli.catalog_root(), endpoint=args.endpoint, force=args.force)
    print(f"Seeded user configuration in {config.user_config_root()}:")
    for path in created:
        print(f"  - {path}")
    print("Review and edit the files, then run `sandboxspec host plan` or `sandboxspec plan` in a project.")
    return 0


if __name__ == "__main__":
    raise SystemExit(cli.run_cli(main))
