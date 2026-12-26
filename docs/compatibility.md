# Compatibility

## Verified native baseline (2026-12-12)

| Component | Version | Notes |
|---|---|---|
| macOS | 27.2.1, arm64 | Apple Silicon |
| `sbx` | v0.56.0 | standalone Homebrew runtime |
| `sbx env` | experimental | explicit paths, `--name`, plan/create/rm support verified |
| OpenCode host CLI | v2.5.1 | V2 `service`/`pair`/`session`/`serve`/`auth` |
| OpenCode Desktop | 2.5.1 | same V2 line |
| OpenCode guest kit | v2.5.0 | one patch behind; guest authoritative |
| VS Code | 1.143.1 | Remote SSH + language/debug extensions present |
| Docker host | 28.5.1 / Compose 2.40.0 | host Docker Desktop not exposed |
| Guest OS (tested image) | Docker Hardened Images Debian 13 (trixie), aarch64 | Python 3.13.5, Docker 29.10.1, Compose v5.8.1 |
| Python | 3.13.5 in project venv | 3.12+ supported; 3.15 not used for the venv |

## Version-sensitive decisions

1. `feature.ssh` is a **JSON** setting in v0.56.0 and is omitted from
   `sbx settings ls --format json`; per-key `sbx settings get --json` is required.
2. `sandboxOptions` has no disk field. `sandbox.disk.dockerVolume` is global
   (default `10g`) and applies at creation. Host free space must be preflighted.
3. `sbx env` explicit paths skip `~/.sbxenv.yaml`; omitting `workspace` is
   mountless. Ports support `sandbox`, `host`, `hostIP`, `protocol`.
4. `sbx env rm` preserves global credential bindings unless `--prune-bindings`;
   the automation does not prune them.
5. Native policy rules carry IDs. Deny rules in a more specific scope take
   precedence per vendor documentation; live verification is required.
6. `opencode auth export` prints credentials including secrets and is forbidden.
   Host CLI 2.5.1 has no `providers` subcommand; the V2 command is `auth`.
7. `opencode machine` exists but is experimental and disabled by default; it is
   not a dependency.
8. A managed OpenCode service uses guest port 49374 by default; the guest
   binary remains authoritative.
9. `sbx policy check` returns exit status **1** for a denied request while still
   printing valid JSON. Verification parses the JSON regardless of that expected
   exit status.
10. Sandbox-scoped local rules report `origin: "scoped"` (kit rules are also
    scoped but have `editable: false`). Ownership and drift logic distinguishes
    editable scoped rules from kit/global rules.
11. `sbx cp` can create a root-owned guest file; composite deployment explicitly
    chowns/chmods the OpenCode JSON to the guest `agent` user.
12. `sbx secret set-custom` cannot copy an existing custom secret to a new scope
    without the value. Rescoping is an interactive operator step; see
    `docs/network-and-secrets.md`.
13. The sbx OpenCode kit may merge a remote `mcp-gateway` entry into the guest
    config. Composite deployment preserves unknown native keys; verification
    checks the reviewed managed subset and reports preserved keys.
14. Native `kits` entries (`kits:` in `sbxenv.yaml`) are passed through to
    `sbx env plan/create` in both guardrail modes. The managed layer does not
    impose a kit source whitelist; native `kit.allowedSources` and vendor parsing
    remain authoritative. Declared kits are shown in the reviewed plan, recorded
    in receipts and reported by verification.
15. Guardrail modes: `security.mode: enforced` (default) retains hard blocks for
    host-exposing native environment features; `security.mode: warn` in a project
    contract allows them with reviewed warnings. `sbx env create` no longer passes
    `--skip-host-commands`, so declared lifecycle/host-command features can be
    approved through the native plan in warn mode while enforced mode still
    blocks them before creation.
16. Host-mounted workspace contract: native `sbx` mounts a declared host
    workspace directory at the **same absolute path** inside the sandbox. A
    project-owned `workspace.mount: host` contract therefore derives
    `workspace.directory` from the resolved project root and requires the native
    layer's `workspace` declaration to resolve to that root. Native inspection
    must report the root as both `workspace` and `effective_working_dir`; if a
    host mount populates `host_mounts`, only entries matching the project root
    are accepted, plus one native addition observed live with `sbx` 0.57.0 on
    Linux: a read-only mount of `<root>/.sandbox/*.sbxenv.yaml` at the same path.
    Live shape confirmation is required before claiming a fully verified release.


## Not yet verified live

- Native Desktop SSH GUI behavior and remote CLI installation.
- Session export/import compatibility across real sessions and versions.
- Managed-service lifecycle when Desktop closes, SSH disconnects and VM stops.
- Local inference `/v1/models` and exact model capability.
- Hosted Go provider ID, endpoints, auth mediation and scoped credential behavior.
- Backup restore into a fresh VM and application-level recovery.
- VS Code debugging breakpoint and extension download paths.
- Full live acceptance across all workflows.
