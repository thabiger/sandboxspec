"""Scaffold project-owned sandbox configuration from the catalog blueprint."""

from __future__ import annotations

import argparse
import re
from collections.abc import Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import yaml

from sandboxspec import cli, config, guest
from sandboxspec.errors import ConfigError, ConflictError


@dataclass(frozen=True)
class ScaffoldResult:
    """Files created by project-owned sandbox scaffolding."""

    project_root: Path
    project_name: str
    template: str
    profiles: tuple[str, ...]
    manifest: Path
    environment_file: Path
    workspace_mount: str = "none"


def derive_project_name(directory: str | Path) -> str:
    """Derive a valid project name from a directory name."""
    raw = Path(directory).resolve().name.lower()
    name = re.sub(r"[^a-z0-9-]+", "-", raw)
    name = re.sub(r"-{2,}", "-", name).strip("-")
    if not name:
        raise ConfigError("cannot derive a project name from this directory; pass --name")
    try:
        return config.validate_project_name(name[:48].strip("-"))
    except ConfigError as exc:
        raise ConfigError(f"cannot derive a valid project name from {raw!r}; pass --name") from exc


def detect_template(project_root: str | Path, catalog_root: str | Path) -> str:
    """Select a catalog template from common project files."""
    root = Path(project_root)
    candidates: list[str] = []
    if (root / "go.mod").is_file():
        candidates.append("golang")
    if any((root / name).is_file() for name in ("pyproject.toml", "setup.py", "requirements.txt")):
        candidates.append("python")
    candidates.append("base")
    for name in candidates:
        path = Path(catalog_root) / "config" / "templates" / f"{name}.yaml"
        if path.is_file():
            return name
    raise ConfigError(f"catalog has no usable starter template under {Path(catalog_root) / 'config/templates'}")


def starter_profiles(catalog_root: str | Path, template_name: str) -> list[str]:
    """Return the reviewed local-only profile set for a starter template."""
    root = Path(catalog_root)
    chain = guest.resolve_template(root, template_name)
    profiles = list(chain.recommended_profiles)
    for required in ("local-llm", "local-only"):
        if required not in profiles:
            profiles.append(required)
    for name in profiles:
        config.resolve_named_config(root, "profiles", name)
    return profiles


def starter_manifest(
    catalog_root: str | Path,
    *,
    name: str,
    template: str,
    connection: str = "desktop-ssh",
    host_workspace: bool = False,
) -> dict[str, Any]:
    """Build the project-owned composition manifest for a starter."""
    if connection not in {"desktop-ssh", "managed-server"}:
        raise ConfigError("connection must be desktop-ssh or managed-server")
    root = Path(catalog_root)
    environment_files = ["catalog:environments/base.sbxenv.yaml"]
    template_layer = root / "config" / "environments" / f"{template}.sbxenv.yaml"
    if template != "base" and template_layer.is_file():
        environment_files.append(f"catalog:environments/{template}.sbxenv.yaml")
    environment_files.append(f"{name}.sbxenv.yaml")
    workspace = (
        {"mount": "host", "git": {"mode": "existing"}}
        if host_workspace
        else {
            "directory": f"/home/agent/workspace/{name}",
            "git": {"mode": "init", "branch": "main"},
        }
    )
    return {
        "schema_version": 1,
        "name": name,
        "environment": {"files": environment_files},
        "template": template,
        "network": {
            "profiles": starter_profiles(root, template),
            "additional_profiles": [],
            "allow": [],
            "deny": [],
        },
        "workspace": workspace,
        "opencode": {
            "files": ["catalog:opencode/base.json", "catalog:opencode/local.json"],
            "connection": connection,
        },
        "inference": {"mode": "local-only", "allow_hosted_data_transfer": False},
        "secrets": {"references": []},
        "backup": {"sessions": True, "databases": []},
    }


def _starter_environment(name: str, *, host_workspace: bool = False) -> dict[str, Any]:
    data: dict[str, Any] = {"schemaVersion": "1", "name": name, "agent": "opencode"}
    if host_workspace:
        data["workspace"] = ".."
    return data


def scaffold_project(
    project_root: str | Path,
    *,
    catalog_root: str | Path,
    name: str | None = None,
    template: str | None = None,
    connection: str = "desktop-ssh",
    host_workspace: bool = False,
) -> ScaffoldResult:
    """Create reviewed project-owned sandbox configuration without overwriting.

    Writes ``.sandbox/sandbox.yaml`` and the project native environment layer
    into an existing project directory, then validates the new composition
    against the catalog. ``host_workspace`` scaffolds a reviewed host-mounted
    workspace contract for the resolved project root instead of the default
    mountless guest workspace.
    """
    root = Path(project_root).expanduser().resolve()
    catalog = Path(catalog_root).resolve()
    if not root.is_dir():
        raise ConfigError(f"project directory does not exist: {root}")
    if host_workspace and root in {Path("/"), Path.home().resolve()}:
        raise ConfigError("host workspace may not mount the filesystem root or home directory")
    manifest_path = config.workspace_manifest_path(root)
    if manifest_path.exists():
        raise ConflictError(f"workspace is already initialized: {manifest_path}")
    project_name = config.validate_project_name(name if name is not None else derive_project_name(root))
    template_name = template if template is not None else detect_template(root, catalog)
    if not config.PROFILE_NAME_RE.fullmatch(template_name):
        raise ConfigError(f"invalid template name: {template_name!r}")
    guest.resolve_template(catalog, template_name)
    manifest = starter_manifest(
        catalog,
        name=project_name,
        template=template_name,
        connection=connection,
        host_workspace=host_workspace,
    )
    environment_path = config.workspace_config_dir(root) / f"{project_name}.sbxenv.yaml"
    if environment_path.exists():
        raise ConflictError(f"project environment layer already exists: {environment_path}")
    created: list[Path] = []
    config_dir = config.workspace_config_dir(root)
    config_dir.mkdir(parents=True, exist_ok=True, mode=0o755)
    try:
        with environment_path.open("x", encoding="utf-8") as handle:
            environment_data = _starter_environment(project_name, host_workspace=host_workspace)
            handle.write(yaml.safe_dump(environment_data, sort_keys=False))
        created.append(environment_path)
        with manifest_path.open("x", encoding="utf-8") as handle:
            handle.write(
                "# Project-owned sandbox composition; reviewed catalog layers are\n"
                "# referenced with catalog: prefixes and local files live beside this manifest.\n"
            )
            handle.write(yaml.safe_dump(manifest, sort_keys=False))
        created.append(manifest_path)
        loaded = config.load_project(catalog, None, project_root=root)
    except Exception:
        for path in reversed(created):
            path.unlink(missing_ok=True)
        raise
    return ScaffoldResult(
        project_root=root,
        project_name=loaded["name"],
        template=loaded["template"],
        profiles=tuple(loaded["network"]["profiles"]),
        manifest=manifest_path,
        environment_file=environment_path,
        workspace_mount=loaded["workspace"].get("mount", "none"),
    )


def format_scaffold(result: ScaffoldResult) -> str:
    """Render the created scaffold files and next steps."""
    lines = [
        f"Initialized project-owned sandbox config for {result.project_name} in {result.project_root}",
        f"  template: {result.template}",
        "  profiles: " + ", ".join(result.profiles),
        f"  workspace mount: {result.workspace_mount}",
        f"  created: {result.manifest}",
        f"  created: {result.environment_file}",
        "",
        "Next steps from the project directory:",
        "  sandboxspec plan       # review the provisioning plan",
        "  sandboxspec provision  # after reviewing the plan and confirming",
    ]
    return "\n".join(lines)


def main(argv: Sequence[str] | None = None) -> int:
    """Parse scaffold arguments, write project-owned config and print next steps."""
    parser = argparse.ArgumentParser(prog="init.py")
    parser.add_argument("--dir", default=".", help="project directory to initialize")
    parser.add_argument("--name", help="project and sandbox name (default: directory name)")
    parser.add_argument("--template", help="catalog template name (default: auto-detect)")
    parser.add_argument("--connection", choices=["desktop-ssh", "managed-server"], default="desktop-ssh")
    parser.add_argument(
        "--host-workspace",
        action="store_true",
        help="declare an explicit host-mounted workspace contract for this project root",
    )
    args = parser.parse_args(argv)
    result = scaffold_project(
        args.dir,
        catalog_root=cli.catalog_root(),
        name=args.name,
        template=args.template,
        connection=args.connection,
        host_workspace=args.host_workspace,
    )
    print(format_scaffold(result))
    return 0


if __name__ == "__main__":
    raise SystemExit(cli.run_cli(main))
