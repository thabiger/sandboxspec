# sandboxspec

Project-owned sandbox configuration, catalog and verification for AI coding
environments. The first backend is native-first automation for independent local
Docker Sandboxes microVMs on macOS (Apple Silicon).

The goal is not another sandbox runtime. Docker Sandboxes, SSH, OpenCode, VS Code,
Git, Docker and Compose remain the primary tools. `sandboxspec` adds the
composite workflows that span those tools: a reviewed catalog of profiles,
templates and environment layers, project-owned `.sandbox/` configuration,
plan/receipt/verification workflows, network-profile reconciliation, connection
guidance, backup/restore and safe removal.

## Install

Published package with an isolated tool environment:

```bash
uv tool install sandboxspec
# or
pipx install sandboxspec
```

Local development checkout (creates `.venv`, installs `requirements.lock` and
the editable package; no native tool, daemon, global policy, credential or
sandbox is changed):

```bash
./install.sh
export PATH="$PWD/.venv/bin:$PATH"
sandboxspec --help
python -m sandboxspec --help
```

Native prerequisites are operator-installed (`sbx` for Docker Sandboxes, plus
`ssh`, `code` and `opencode` when those workflows are used). The tool never
installs or upgrades native tools, restarts the daemon, logs in or creates a
sandbox during installation.

## Typical command flow

Host configuration and baseline (once per host, from any directory):

```bash
sandboxspec config init        # copy shipped host baseline to ~/.config/sandboxspec
sandboxspec discover           # read-only native capability evidence
sandboxspec host plan          # review host settings and security assertions
sandboxspec host apply         # after reviewing the plan and confirming
sandboxspec host check         # verify mandatory baseline assertions
```

Project lifecycle (from the project directory):

```bash
sandboxspec init                     # local inference via ${LLM_ENDPOINT} seeded in the project sbxenv
sandboxspec init --inference hosted  # external/hosted provider composition
sandboxspec init --llm-endpoint 'http://127.0.0.1:11435/v1'  # literal URL or '${CUSTOM_ENDPOINT}'
sandboxspec init --list-templates    # show shipped/user/project templates and detection markers
sandboxspec init --interactive       # arrow-key picker for template, inference, profiles, connection and workspace

sandboxspec plan              # review the provisioning plan
sandboxspec provision         # after reviewing and confirming
sandboxspec verify
sandboxspec connect           # native OpenCode Desktop/VS Code/SSH guidance
# work natively, then:
sandboxspec backup
sandboxspec restore --backup <backup-id> --project <new-project>  # mountless target
sandboxspec remove            # backup-gated, explicitly confirmed
```

After changing mutable project configuration, run `sandboxspec plan` and
`sandboxspec reconcile` (or `sandboxspec apply` inside the project) and then
`verify` again. Every mutating command prints its reviewed plan and hash and
requires confirmation; see `docs/workflows.md`.

Project-owned sandbox configuration lives beside the project source and references
the tool's shipped catalog. The project repository owns `.sandbox/sandbox.yaml`,
its native environment layer and optional project-local profiles, templates and
OpenCode fragments. Inference mode and local endpoint are project settings;
`local-llm` / `local-only` are local defaults, not mandatory locks. Default
scaffolding writes `${LLM_ENDPOINT}` and seeds `LLM_ENDPOINT` in the project
sbxenv `env:` layer; endpoint and profile destinations may use strict `${NAME}`
references resolved from those `env:` layers. Legacy `projects/<name>.yaml`
compositions remain available with `--project` / `PROJECT=`.

User host overrides and a user catalog overlay live outside the package under
`~/.config/sandboxspec/` (override with `SANDBOXSPEC_CONFIG`; also XDG-aware).
Add `templates/<name>.yaml`, `profiles/<name>.yaml`,
`environments/<name>.sbxenv.yaml`, or `opencode/<name>.json` there; same-name
files replace shipped catalog files entirely, and templates can declare
`detect.files` for automatic selection during `init`. Runtime state defaults to
`~/.local/state/sandboxspec` (override with `SANDBOXSPEC_STATE`).

Everyday work stays native:

```bash
sbx ls
sbx inspect demo-api
ssh -o ForwardAgent=no demo-api.sbx
code --remote ssh-remote+demo-api.sbx /home/agent/workspace/demo-api
```

## Design rules

- **Native first.** `sbx env`, `sbx settings`, `sbx policy`, `sbx secret`,
  `sbx port`, SSH, VS Code and OpenCode are used directly and documented.
- **Configuration over code.** Native settings, environment layers, OpenCode JSON,
  profiles, templates and projects are data. Adding an ordinary supported vendor
  setting normally requires no Python change.
- **Packaged catalog, project-owned config.** The reviewed catalog ships with the
  package; each project repository owns only its `.sandbox/` configuration and
  may extend the catalog locally without shadowing catalog names.
- **Independent security checks.** Mandatory assertions inspect effective native
  state; they are not derived from the configuration being checked.
- **No silent fallback or widening.** Default `enforced` mode blocks host mounts,
  host commands, passthroughs and other host-exposing native features. A
  project-owned manifest may explicitly declare `workspace.mount: host` to mount
  only its resolved project root as a first-class contract; native inspection
  must match it exactly, source is host-owned (skipped by backups), and restore is
  mountless-only. An explicit project-level `security.mode: warn` allows other
  vendor features with warnings shown in the reviewed plan; cloud execution and
  repository integrity safeguards remain rejected. Nothing is widened silently.

## Repository map

```text
src/sandboxspec/
  config.py        immutable AppSettings snapshot, settings scope and UTC helpers
  bootstrap.py     composition root wiring settings, adapters, ports and services
  domain/          pure models and rules (no I/O, config, frameworks or outer layers)
  services/        use cases and services/ports.py Protocol ports
  adapters/        native argv, sbx gateways, catalog/files, state/archive, SSH
  entrypoints/     CLI dispatch, thin commands, presentation and TUI
  data/            packaged catalog and legacy example projects
tests/             contract, unit, integration and opt-in live tests
docs/              architecture, configuration, contracts, workflows, security, testing
```

Compatibility import facades (`app.py`, `cli.py`, `scaffold.py`,
`errors.py`, `runner.py`, `commands/*`) exist only for
`tests/contracts/` imports; target code imports the layered modules directly.

| Concern | Use case / module |
|---|---|
| Settings snapshot and helpers | `config.py` |
| Composition root and per-invocation app | `bootstrap.py` |
| Capability discovery and user config | `services/discover_capabilities.py`, `services/manage_user_config.py`, `entrypoints/commands/discover.py`, `entrypoints/commands/config.py` |
| Host baseline | `services/host_baseline.py`, `entrypoints/commands/host.py` |
| Project scaffold and context | `services/scaffold_project.py`, `services/project_context.py`, `entrypoints/commands/init.py` |
| Plan, provision, reconcile and receipts | `services/project_commissioning.py`, `services/provision_project.py`, `services/reconcile_project.py`, `services/receipts.py`, `entrypoints/commands/plan.py`, `entrypoints/commands/apply.py`, `entrypoints/commands/provision.py`, `entrypoints/commands/reconcile.py` |
| Verify and connect | `services/verify_project.py`, `services/connect_project.py`, `entrypoints/commands/verify.py`, `entrypoints/commands/connect.py` |
| Backup, restore and remove | `services/backup_project.py`, `services/restore_project.py`, `services/remove_project.py`, `entrypoints/commands/backup.py`, `entrypoints/commands/restore.py`, `entrypoints/commands/remove.py` |
| Policy reconciliation and guest bootstrap | `services/policy_reconciliation.py`, `services/guest_bootstrap.py`, `services/ports.py` |
| Pure domain rules | `domain/` (`plan.py`, `network.py`, `security.py`, `settings.py`, `environment.py`, `opencode.py`, `templates.py`, `backup.py`, `verification.py`, `operations.py`, `urls.py`, and sibling models) |
| Native and file adapters | `adapters/` (`native_runner.py`, `sbx_*.py`, `catalog_repository.py`, `config_files.py`, `state_store.py`, `archive_store.py`, `opencode_store.py`, `workspace_files.py`, `capability_probe.py`, `disk_space.py`, `ssh_config.py`) |
| CLI, presentation and TUI | `entrypoints/cli.py`, `entrypoints/commands/`, `entrypoints/presentation.py`, `entrypoints/tui.py` |

## Development

```bash
./install.sh          # local .venv, requirements, editable package install
./check.sh            # strict gates: format, lint, types, architecture, complexity, tests
./check.sh --fix      # safe Ruff autofixes/formatting, then run all gates
make check            # same gates through make
make lint             # single check: Ruff lint across the repository
make test             # single check: pytest suite
```

`./check.sh` uses the local `.venv` tools and runs every gate even when an
earlier one fails. All six gates are strict: no report-only mode and no
import-linter ignore exemptions; only permanent policy and CLI contract test
exceptions documented in `docs/testing.md` remain. `./install.sh` can be rerun
safely; it installs only
the local `.venv` tools and editable package.

## Documentation

- `docs/installation.md` — native prerequisites, package install and first host baseline
- `docs/architecture.md` — trust boundaries, module layers and authority/drift model
- `docs/configuration.md` and `docs/contracts.md` — configuration layout and schemas
- `docs/workflows.md` — command flow, planning/confirmation, drift and exit codes
- `docs/security-model.md`, `docs/network-and-secrets.md`, `docs/opencode-desktop.md`,
  `docs/vscode-and-compose.md`, `docs/backup-and-recovery.md` — security and native workflows
- `docs/testing.md` — quality gates, offline suite layout, live acceptance and remaining risks
- `docs/compatibility.md` and `docs/troubleshooting.md` — verified native baseline and recovery
- `AGENTS.md` — contribution, documentation and architecture rules for coding agents
