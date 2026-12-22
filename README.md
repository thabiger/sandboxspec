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

```bash
uv tool install sandboxspec
# or
pipx install sandboxspec
```

Native prerequisites are operator-installed (`sbx` for Docker Sandboxes, plus
`ssh`, `code` and `opencode` when those workflows are used). The tool never
installs or upgrades native tools, restarts the daemon, logs in or creates a
sandbox during installation.

## Quick start

Seed editable host configuration (optional but recommended for host-specific
settings):

```bash
sandboxspec config init        # copy shipped host baseline to ~/.config/sandboxspec
```

Review and apply the host baseline:

```bash
sandboxspec discover          # read-only native capability evidence
sandboxspec host plan        # review host settings and security assertions
sandboxspec host apply       # after reviewing the plan and confirming
sandboxspec host check       # verify mandatory baseline assertions
```

Initialize and run a project-owned sandbox from a project directory:

```bash
cd /path/to/your/project
sandboxspec init              # local inference default at http://127.0.0.1:11434/v1
sandboxspec init --inference hosted  # external/hosted provider composition
sandboxspec init --endpoint '${OLLAMA_ENDPOINT}'  # resolve endpoint from project sbxenv env
sandboxspec init --list-templates   # show shipped/user/project templates and detection markers
sandboxspec init --interactive      # arrow-key picker for template, inference, profiles, connection and workspace
sandboxspec plan              # review the provisioning plan
sandboxspec provision         # after reviewing and confirming
sandboxspec verify
```

Project-owned sandbox configuration lives beside the project source and references
the tool's shipped catalog. The project repository owns `.sandbox/sandbox.yaml`,
its native environment layer and optional project-local profiles, templates and
OpenCode fragments. Inference mode and local endpoint are project settings;
`local-llm` / `local-only` are local defaults, not mandatory locks. Endpoint and
profile destinations may use strict `${NAME}` references resolved from the
project `sbxenv` `env:` layers. Legacy `projects/<name>.yaml` compositions remain
available with `--project` / `PROJECT=`.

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
src/sandboxspec/            package modules and cwd-oriented CLI dispatcher
src/sandboxspec/data/       package catalog: platform baseline, native sbxenv layers,
                            profiles, templates, OpenCode JSON and legacy examples
tests/                      offline unit/integration tests with fake native tools
docs/                       architecture, installation, configuration, workflows, security, testing
```

## Development

```bash
./install.sh          # local .venv, requirements, editable package install
./check.sh            # format, lint, types, architecture, complexity and tests
./check.sh --fix      # format and apply safe Ruff autofixes, then run all gates
make check            # same gates through make
```

`make test` and `make lint` remain available for single checks. `./check.sh`
uses the local `.venv` tools and runs every gate even when an earlier one
fails; Ruff format, Ruff lint and type checks block directly with only the
permanent exceptions documented in `docs/testing.md`. See `docs/testing.md`
for gate details.

See `docs/architecture.md` for the design, `docs/configuration.md` and
`docs/contracts.md` for the configuration contract, and `docs/testing.md` for
verification scope. Contribution and documentation rules for agents are in
`AGENTS.md`.
