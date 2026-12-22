# Architecture

## Trust boundaries

```text
Trusted macOS host
  packaged shipped catalog (profiles, templates, platform.yaml, secret catalog)
  optional user catalog overlay (~/.config/sandboxspec whole-file overrides + host config)
  reviewed project repository (.sandbox/sandbox.yaml and local config)
                     |
                     v
  sandboxspec CLI -> layered package (domain/services/adapters) -> native sbx CLI/daemon
                              -> protected state/audit/backups
  OpenCode Desktop / VS Code / browser
                 |
                 | native SSH or explicit loopback tunnel
                 v
Project microVM (untrusted execution)
  OpenCode server/sessions, VS Code Server, workspace,
  private Docker daemon, databases, application processes
```

Docker Sandboxes owns lifecycle, isolation, credential mediation and native policy.
The automation owns declared intent, composite operation receipts and verification
evidence. Guest files, scripts, archives, logs, project settings and model output
are untrusted. No guest-side claim establishes host policy integrity.

Project-owned configuration is reviewed intent, not an authority expansion: it is
confined to `.sandbox/`, resolved without path escapes, bound into plan hashes and
receipts with provenance, and cannot modify the host baseline, hard security
invariants or secret catalog. User catalog overlay files are validated with the
same closed schemas and path rules as shipped files and replace same-name shipped
entries entirely; project-local `.sandbox/` entries cannot shadow catalog or user
profile/template names.
The single explicit project-scoped host exception is `workspace.mount: host`,
which mounts only the resolved project root and is verified against native
inspection; host-mounted source is host-owned, skipped by backups and never a
restore target.

## Capability ownership

| Concern | Authority | Automation role |
|---|---|---|
| Environment creation, resources, ports, kits | `sbx env` / `sbxenv.yaml` | validate guardrail mode, compose explicit layers, surface warnings/kits, coordinate commissioning |
| Host settings | `sbx settings` | generic metadata-driven compare/apply/verify |
| Network enforcement | `sbx policy` | compose reviewed profiles, track owned rule IDs, detect drift |
| List/inspect/logs/stop/copy | `sbx` | none (native usage documented) |
| SSH / VS Code | `ssh`, VS Code Remote SSH | verify identity and print native path |
| OpenCode config/models | native OpenCode JSON/CLI | deploy reviewed files, coordinate service if selected |
| Secrets | `sbx secret` | catalog selection, scope checks, verification |
| Guest software | native package managers | generic templates, idempotent bootstrap |
| Backup/restore/removal | native tools | composite consistency, manifests, safety gates |

## Module boundaries

The package is a layered architecture behind explicit ports. Target code must
respect the import direction: `domain/` is pure rules and models; `services/`
holds use cases and ports and depends only on `domain/` and other services;
`adapters/` implements service ports using native processes, files and state;
`entrypoints/` parses arguments, invokes one use case and formats results;
`bootstrap.py` is the composition root; `config.py` is only the immutable
settings snapshot.

The enforced `import-linter` contracts in `pyproject.toml` mirror these
boundaries with no `ignore_imports` exemptions:

- the layer direction is `entrypoints -> bootstrap -> adapters -> services -> domain`;
- `domain/` and `services/` may not import config, bootstrap, adapters,
  entrypoints or framework/I/O modules (`yaml`, `subprocess`, `socket`, `http`,
  `urllib`, `tarfile`, `fcntl`, `tempfile`, `shutil`, `os`); pure URL parsing for
  domain validation lives in `src/sandboxspec/domain/urls.py`;
- entrypoints call services and bootstrap, never adapters or config directly, and
  only `bootstrap.py` directly imports `config.py`.

- `src/sandboxspec/config.py` — immutable environment-derived `AppSettings` snapshot,
  settings scope binding and UTC timestamp helpers.
- `src/sandboxspec/bootstrap.py` — composition root: builds adapters, ports and services from
  one settings snapshot and binds the per-invocation `App` context.
- `src/sandboxspec/domain/` — pure models and rules: errors, catalog, values, variables,
  pure URL parsing, guardrails, plan and confirmation digests, project specs, settings metadata,
  network policy composition, environment findings, templates, OpenCode matching, verification,
  backup rules, secrets redaction, security invariants and typed operation/execution options.
- `src/sandboxspec/services/ports.py` — domain-language `Protocol` ports owned by services.
- `src/sandboxspec/services/` — use cases: project context and commissioning, plan/provision,
  reconcile, verify, connect, backup/restore/remove, policy reconciliation, host baseline,
  capability discovery, user config, scaffold and guest bootstrap; plus receipt building.
- `src/sandboxspec/adapters/` — port implementations: native argv runner, `sbx`
  environment/settings/policy/guest/secret gateways, catalog repository, config file hashing,
  state store, archive store, OpenCode store, workspace files, capability probe, disk space and
  SSH config.
- `src/sandboxspec/entrypoints/cli.py` — CLI entry point: logging, settings scope, dispatch and
  error-to-exit-code mapping.
- `src/sandboxspec/entrypoints/commands/` — thin command modules (`config`, `init`, `plan`,
  `apply`, `provision`, `reconcile`, `verify`, `connect`, `backup`, `restore`, `remove`,
  `discover`, `host`) that parse arguments, print reviewed plans, confirm and map errors.
- `src/sandboxspec/entrypoints/presentation.py` — plan/report rendering, redacted display and
  confirmation checks (`require_confirmation`) called by commands.
- `src/sandboxspec/entrypoints/tui.py` — interactive terminal pickers for CLI selections.
- `src/sandboxspec/data/` — packaged catalog and legacy example projects.

Minimal CLI-contract compatibility import facades remain at
`src/sandboxspec/app.py`, `cli.py`, `scaffold.py`, `errors.py`, `runner.py` and
`src/sandboxspec/commands/*`. They exist only for `tests/contracts` imports;
target code must not import them and must use the target modules directly.

## Authority and drift

Native state is authoritative. Receipts never become the runtime truth. Every
composite operation reconciles against live `sbx` state before mutating and
re-reads it before declaring success. Direct native operations may create drift;
the next plan/verify reports it and does not auto-adopt or auto-delete unknown
rules, ports, mounts or services.

There is no background monitor, daemon, workflow engine or custom configuration
DSL in this release.

See `docs/configuration.md` and `docs/contracts.md` for configuration behavior and
schemas. Documentation and contribution rules for agents are in `AGENTS.md`.
