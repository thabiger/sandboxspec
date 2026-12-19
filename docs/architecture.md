# Architecture

## Trust boundaries

```text
Trusted macOS host
  trusted catalog repository (profiles, templates, platform.yaml, secret catalog)
  reviewed project repository (.sandbox/workspace.yaml and local config)
                     |
                     v
  ai-workspace CLI / Make -> focused Python lib -> native sbx CLI/daemon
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
invariants or secret catalog. Catalog profile/template names cannot be shadowed.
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

- `lib/config.py` — safe YAML/JSON loading, duplicate-key rejection, small owned schema,
  workspace discovery and catalog/project reference resolution.
- `lib/scaffold.py` — project-owned `.sandbox` scaffold from catalog templates and profiles.
- `lib/app.py` — cwd-oriented `ai-workspace` command dispatcher over the thin scripts.
- `lib/guardrails.py` — enforced/warn modes, mode-sensitive findings and warning rendering.
- `lib/plan.py` — shared reviewed-plan model and deterministic confirmation digest.
- `lib/project.py` — project context, provisioning/reconciliation plans, commissioning, receipts.
- `lib/verify.py` — read-only project verification report.
- `lib/runner.py` — trusted argv execution, cloud guard, redaction, no shell.
- `lib/settings.py` — generic native metadata, typed serialization, plan/apply.
- `lib/environment.py` — explicit native environment layers, workspace-contract and identity checks.
- `lib/policy.py` — profile composition, native rule IDs, ownership and drift.
- `lib/security.py` — independent S01–S12 assertions.
- `lib/guest.py` — generic templates, Debian/ARM64 discovery, bootstrap.
- `lib/opencode.py` — native JSON composition and guest deployment.
- `lib/state.py` — locks, atomic receipts and journal.
- `lib/recovery.py` — safe archives, manifests and restore validation.

## Authority and drift

Native state is authoritative. Receipts never become the runtime truth. Every
composite operation reconciles against live `sbx` state before mutating and
re-reads it before declaring success. Direct native operations may create drift;
the next plan/verify reports it and does not auto-adopt or auto-delete unknown
rules, ports, mounts or services.

There is no background monitor, daemon, workflow engine or custom configuration
DSL in this release.

For a file-by-file guide, runtime flows and a reading order, see
`docs/codebase-walkthrough.md`. For the current engineering review and next
refactors, see `docs/maintainability-review.md`. Documentation and contribution
rules for agents are in `AGENTS.md`.
