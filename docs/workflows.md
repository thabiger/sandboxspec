# Workflows

`make` is an optional convenience over directly callable scripts. It is not a new
command hierarchy. Every mutating workflow prints native argv (redacted), the
scope, the plan hash and requires confirmation. A noninteractive run must present
the exact reviewed plan hash; there is no blanket `--yes`.

## Composite targets

| Target | What it coordinates |
|---|---|
| `make install` | user-local Python dependencies only |
| `make discover` | read-only native versions, settings, policies and capability evidence |
| `make plan` | host settings baseline (no `PROJECT`) |
| `make apply` | host baseline (no `PROJECT`) or mutable reconciliation (`PROJECT`) |
| `make plan PROJECT=demo-api` | native `sbx env plan` + policy/template/OpenCode/security plan |
| `make provision PROJECT=demo-api` | create with native `sbx env create`, then policy, bootstrap, workspace, OpenCode |
| `make verify PROJECT=demo-api` | read-only identity, workspace-contract inspection/mode warnings, policy, kits, settings, config and drift checks |
| `make connect PROJECT=demo-api` | native Desktop/VS Code/SSH instructions, or managed service plan |
| `make backup PROJECT=demo-api` | consistent source/session/config backup with manifest (host-mounted projects skip host-owned source) |
| `make restore BACKUP=... PROJECT=...` | restore a mountless backup into a new, explicitly declared mountless environment |
| `make remove PROJECT=demo-api` | backup/identity gate, then native removal with confirmation (never deletes a host-mounted project root) |

## Everyday native commands

```bash
sbx ls
sbx inspect demo-api
ssh -o ForwardAgent=no demo-api.sbx
code --remote ssh-remote+demo-api.sbx /home/agent/workspace/demo-api
```

Inside the guest, use native `git`, `docker compose`, package managers and
OpenCode. There are intentionally no wrappers for list, logs, shell, port,
secrets, stop, sessions, copy or open.

## Typical project lifecycle

```bash
make plan PROJECT=demo-api
make provision PROJECT=demo-api
make verify PROJECT=demo-api

# work natively
ssh -o ForwardAgent=no demo-api.sbx
code --remote ssh-remote+demo-api.sbx /home/agent/workspace/demo-api

# change only policy or guest-mutable configuration, then:
make plan PROJECT=demo-api
make apply PROJECT=demo-api
make verify PROJECT=demo-api

make backup PROJECT=demo-api
make remove PROJECT=demo-api
```

## Planning and confirmation

The plan hash covers the project file (including `security.mode` and workspace
mount contract), native environment file hashes, native `sbx env plan` output,
policy plan, declared kits, risk warnings, composed OpenCode JSON and security
issues. If any of those change, the old hash is rejected. Native `sbx env create`
and `sbx env rm` still show and request their own native approval; the automation
does not use `--force` by default. Lifecycle and command-backed native features
are not skipped by automation; native approval remains authoritative.

In default `enforced` mode host-exposing native features fail validation, except
an explicit project-owned `workspace.mount: host` contract for exactly the
resolved project root; the plan shows the host workspace notice and verification
requires an exact native inspection match. In explicit `warn` mode other
host-exposing features are listed as risk warnings before confirmation and
recorded in the receipt; provisioning continues after confirmation. Switching
modes or workspace contracts requires editing the project contract and running
plan/reconcile so the receipt and verification agree. Changing the workspace
mount contract is a recreation-required difference.

## Drift and direct native operations

A manual `sbx policy allow`, port publication or setting change is drift until
the operator records it in trusted configuration or revokes it. `make verify`
reports unmanaged sandbox-scoped rules, settings mismatches, guest config changes
and config-hash changes. It reports mode-accepted inspection findings as
warnings rather than failures, verifies the workspace mount contract, and lists
declared kits and inherited/kit rules. It never auto-adopts or deletes unknown
resources. Host-mounted projects report a host-workspace warning and pass the
workspace check only when inspection matches the resolved project root.

Creation-only differences (workspace mount contract, kits, ports, secrets,
bindings, sandbox options) require migration: verified backup, restore to a
fresh name, validation, then removal of the old environment. Host-mounted
projects have no source archive in backups and restore is mountless-only, so host
source recovery uses host backup/VCS. `make apply` refuses to automate
`sbx env rm` followed by create.

## Exit codes

| Code | Meaning |
|---|---|
| 0 | success |
| 2 | invalid configuration |
| 3 | missing native capability |
| 4 | policy/security block |
| 5 | conflict or drift |
| 6 | runtime failure |
| 7 | backup failure |
| 8 | cancellation |
