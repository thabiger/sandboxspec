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
./install.sh          # user-local .venv only; no vendor/global mutation
make discover         # read-only native capability evidence
make plan             # review host settings and security assertions
make apply            # after reviewing the plan and confirming
make test             # offline unit/integration suite
```

Create a project only after the host baseline is reviewed:

```bash
make plan PROJECT=demo-api
make provision PROJECT=demo-api
make verify PROJECT=demo-api
```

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
  host commands, passthroughs and other host-exposing native features. An explicit
  project-level `security.mode: warn` allows those vendor features with warnings
  shown in the reviewed plan; cloud execution and repository integrity safeguards
  remain rejected. Nothing is widened silently.

## Repository map

```text
config/       platform baseline, native sbxenv files, profiles, templates, OpenCode JSON
projects/     project compositions and their native environment layers
lib/          safe config, runner, settings, policy, environment, guest, state, recovery
scripts/      discover, platform, provision, reconcile, verify, connect, backup, restore, remove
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
