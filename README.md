# ai-workspace

Native-first configuration and automation for running coding agents and development
environments in independent local Docker Sandboxes microVMs on macOS (Apple Silicon).

The goal is not another sandbox manager. Docker Sandboxes, SSH, OpenCode, VS Code,
Git, Docker and Compose remain the primary tools. This repository adds only the
composite workflows that genuinely span those tools: host baseline reconciliation,
project provisioning, network-profile reconciliation, verification, connection
guidance, backup/restore and safe removal.

## Quick start

```bash
./install.sh          # user-local .venv and .venv/bin/ai-workspace wrapper
make discover         # read-only native capability evidence
make plan             # review host settings and security assertions
make apply            # after reviewing the plan and confirming
make test             # offline unit/integration suite
```

Project-owned sandbox configuration lives beside the project source and references
the tool's catalog:

```bash
export PATH="$PWD/.venv/bin:$PATH"
cd /path/to/your/project
ai-workspace init       # scaffold .sandbox/workspace.yaml from the catalog
ai-workspace plan       # review the provisioning plan
ai-workspace provision  # after reviewing and confirming
ai-workspace verify
```

The tool repository keeps the reviewed catalog (`config/profiles`,
`config/templates`, base environment layers, OpenCode JSON, host baseline). The
project repository owns `.sandbox/workspace.yaml`, its native environment layer
and optional project-local profiles, templates and OpenCode fragments. Legacy
`projects/<name>.yaml` compositions still work with `--project` / `PROJECT=`.
See `docs/configuration.md` for resolution rules and security boundaries.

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
- **Thin automation.** Make targets exist only for composite work; there are no
  wrappers for `sbx ls`, logs, shells, ports, secrets, sessions or stop.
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
config/       catalog: platform baseline, native sbxenv layers, profiles, templates, OpenCode JSON
projects/     legacy and example project compositions
.sandbox/     (per project repo) project-owned workspace manifest, layers and local catalog extensions
lib/          safe config, scaffold, app dispatcher, runner, settings, policy, environment,
              guest, state, recovery, project workflow and verification
scripts/      thin entry points plus the installed ai-workspace wrapper target
tests/        offline unit/integration tests with fake native tools
docs/         architecture, installation, configuration, workflows, security, testing
```

## Status

This is an **implemented and partially live-verified** system. The host baseline
has been applied and checked, and the disposable `demo-api` environment has been
provisioned, policy-scoped and verified. The protected `example-sandbox` sandbox is
running and was not recreated. Live A01–A21, the real Desktop/VS Code workflow,
local inference, Go/Delve, nested builds, hosted inference and a real restore test
remain operator-run and must not be claimed as passed.

For a guided code tour see `docs/codebase-walkthrough.md`; the engineering review
and next refactors are in `docs/maintainability-review.md`. Contribution and
documentation rules for agents are in `AGENTS.md`.

See `docs/implementation-status.md` for the evidence record and
`docs/final-report.md` for the provisional final report.
`phase-9-implementation-plan-v2.2.md` is the authoritative specification.
