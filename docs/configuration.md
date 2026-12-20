# Configuration

## Native data stays native

The repository does not duplicate Docker Sandboxes or OpenCode schemas.

The shipped catalog lives inside the package under `src/sandboxspec/data/`
(`config/` and legacy `projects/` in the source tree; packaged resources in an
installed wheel). User host overrides live under `~/.config/sandboxspec/`
(override with `SANDBOXSPEC_CONFIG`), and project configuration lives under
`.sandbox/` in the project repository.

| File | Purpose |
|---|---|
| `data/config/platform.yaml` | owned host-baseline envelope using native `sbx.settings` keys |
| `data/config/environments/*.sbxenv.yaml` | catalog native environment layers; passed to `sbx env` |
| `data/config/opencode/*.json` | catalog native OpenCode configuration fragments |
| `data/config/profiles/*.yaml` | reviewed network rule composition |
| `data/config/templates/*.yaml` | guest package/check/recipe manifests |
| `.sandbox/sandbox.yaml` | project-owned composition manifest (in the project repository) |
| `data/projects/<name>.yaml` | legacy/example small composition envelope only |
| `data/config/secrets.example.yaml` | metadata/references, never secret values |

### User host configuration

Shipped values are safe defaults, including the documentation-only local
inference endpoint `192.0.2.10`. Seed user overrides before using local inference
or host-specific settings:

```bash
sandboxspec config init
sandboxspec config init --endpoint http://192.0.2.10:1234/v1
sandboxspec config path
```

User files override shipped catalog files of the same relative name. The seeded
set is `platform.yaml`, `opencode/local.json` and `profiles/local-llm.yaml` so
the platform endpoint, OpenCode `baseURL` and local-inference policy stay aligned.
`--endpoint` rewrites all three consistently; review the files before applying the
host baseline. Precedence is shipped catalog < user config < project `.sandbox/`,
with the project-local shadowing restriction below still enforced against both
catalog and user-config entries.

## Generic host settings

`config/platform.yaml` accepts arbitrary native setting names:

```yaml
sbx:
  settings:
    set:
      feature.ssh:
        enabled: true
        variant: ""
        variantPayload: ""
      skills.defaultMode: "off"
    unset:
      - ssh.agentSocketPath
```

The reconciler discovers type metadata from `sbx settings ls --format json` and,
for declared keys omitted from that listing, from `sbx settings get KEY --json`.
This matters in v0.56.0: `feature.ssh` is hidden from `settings ls` and is a JSON
object, not a boolean. Values are serialized by native type and passed as one
argv element. The automation never shell-quotes before execution and never
hardcodes a per-key Python mapping.

Adding an ordinary supported native setting requires only a YAML edit:

```yaml
sbx:
  settings:
    set:
      some.new.nativeSetting: 42
```

The native command shown by `make plan` is `sbx settings set some.new.nativeSetting 42`.
If the installed vendor rejects the key or type, the error is shown; there is no
guessed default and no fallback.

`unset` is explicit. Removing a key from YAML does not unset it.

## Native environment composition

Native layers are passed explicitly and in order:

```bash
sbx env plan \
  config/environments/base.sbxenv.yaml \
  config/environments/python.sbxenv.yaml \
  projects/demo-api.sbxenv.yaml
```

`projects/demo-api.yaml` records the same ordered file list, the template, the
profiles, the canonical guest workspace and the native OpenCode files. It does
not restate CPUs, memory, ports or OpenCode provider fields.

### Native kits

`kits` is a native `sbxenv.yaml` field and is passed through unchanged to
`sbx env plan` / `create`. It accepts the vendor's native forms, including kit
references, `{source, args}` objects and the source types supported by the
installed `sbx` version. The repository does not impose a narrower source
whitelist; native `kit.allowedSources` settings and the native plan validate
sources and syntax.

The provisioning plan lists declared kits per ordered environment layer so they
remain visible even when a native plan diff omits unchanged entries. Receipts
record declared kits as intent, and verification reports declared kits and all
inherited/kit policy rules. For reproducibility, prefer immutable references
(digest-pinned OCI or commit-pinned Git refs), but pinning is a recommendation,
not a validator rule. Kit-induced mounts, ports and MCP registrations are still
checked against the project guardrail mode after creation.

### Guardrail modes

Projects may declare an optional mode in `projects/<name>.yaml`:

```yaml
security:
  mode: enforced   # default when omitted; or warn
```

`enforced` is the default and matches the repository's historical hard blocks for
host-exposing native features. `warn` is an explicit reviewed opt-in: those
features are allowed, but the provisioning plan shows a **Risk warnings** section
with invariant codes, fields and consequences before confirmation. Warnings are
covered by the project/plan hash; mode, warnings and declared kits are recorded in
the receipt and checked by `make verify`.

`security.mode` is orthogonal to the workspace mount contract described below:
`workspace.mount: host` is accepted under `enforced`, while every other
host-exposing field still follows the guardrail mode.

### Host-mounted project workspace

Mountless (`workspace.mount: none`, the default) creates the canonical guest
workspace under `/home/agent`. A project-owned `.sandbox/sandbox.yaml` may
instead declare a first-class host-mounted workspace contract for its resolved
project root:

```yaml
# .sandbox/sandbox.yaml
workspace:
  mount: host
  git:
    mode: existing        # the only supported mode; no guest-side init/clone
```

```yaml
# .sandbox/<name>.sbxenv.yaml
workspace: ..
```

- `workspace.directory` must be omitted for host mounts; the effective workspace
  path is the resolved `project_root` (native `sbx` mounts the host directory at
  the same absolute path inside the guest). `sandboxspec init --host-workspace`
  scaffolds this layout.
- The native `workspace` declaration is resolved relative to the layer file that
  declares it (or absolute) and must resolve exactly to the project root.
  Variable expressions, `clone: true`, object fields other than `path`/`clone`,
  relative escapes and mounts of `/` or the home directory are rejected. At least
  one layer must declare the workspace.
- Additional workspaces, kit mounts, runtime mounts and all other host-exposing
  fields keep their existing enforced/warn behavior; a host-mounted project
  cannot smuggle extra mounts in `enforced` mode.
- Mounted by native `sbx`, the same absolute path is the guest workspace, so
  `make connect`, OpenCode sessions and backup commands use the resolved project
  root directly. Guest package bootstrap and OpenCode JSON deployment still run
  normally; the guest-side workspace `git init`/`clone` step is skipped because
  the host project root is already authoritative.
- Host-mounted projects skip source archiving in `make backup` (`workspace_backup:
  host-skipped`, no archive, categories `sessions` and `configuration`). Restore
  refuses host-skipped backups and host-mounted targets: host source recovery is
  the host backup/VCS, while `make restore` stays mountless-only. Removal never
  modifies or deletes the host project directory.
- The operator accepts that the guest can modify host project files. Treat the
  mounted directory as untrusted before running host-side commands; see
  `docs/security-model.md`.

Mode-dependent native features are:

- `workspace` (when not the reviewed host workspace contract), `additionalWorkspaces`, `mounts`, `sandboxOptions.mounts`
- `lifecycle`
- MCP declarations / local MCP command servers
- credential `bindings`
- literal/command secret sources and non-standard vault references
- literal/command registry credentials
- `sandboxOptions.template`, `profile`, `gpu`, `display`, `usb`, `fuse`, `skills`,
  `writableEnvFiles`
- non-loopback `ports[].hostIP`
- credential-shaped `env` values
- post-create inspection findings: workspace/host/runtime mounts, non-loopback
  published ports and native host MCP registrations

In `enforced` these are blocked; in `warn` they are reported as warnings (and
`make verify` reports them as `WARNING`, not `FAIL`). Always hard in both modes:
cloud rejection, trusted argv/no-shell execution, path/config safety, project and
sandbox identity, explicit confirmation, secret redaction, host-baseline
assertions and effective project policy/local-only verification. Malformed native
values still fail via the vendor parser or explicit structural errors. Custom
`template`/`profile` images must still satisfy guest bootstrap assumptions or
fail explicitly during bootstrap.

## OpenCode JSON

Host and guest use the OpenCode 2.5 line. The local provider is native V2 JSON:

```json
{
  "model": "local/llama",
  "providers": {
    "local": {
      "package": "@opencode/ai/providers/openai-compatible",
      "settings": {"baseURL": "http://192.0.2.10:1234/v1"}
    }
  }
}
```

Objects merge recursively; arrays and scalars replace. Duplicate JSON keys are
rejected. The composed file is deployed inside the guest as
`~/.config/opencode/opencode.json`; the previous file is preserved as
`opencode.json.sandboxspec.bak`. The local `baseURL` must agree with
`platform.inference.local.endpoint`, so the endpoint is not duplicated silently.

Add provider/model/permission properties directly in JSON; no Python provider or
model mapping exists. Never put raw API keys in this file.

## Project-owned configuration

A project repository can own its sandbox composition beside its source code:

```text
<project>/.sandbox/
  sandbox.yaml          composition manifest (same envelope as projects/<name>.yaml)
  <name>.sbxenv.yaml       project native environment layer
  profiles/*.yaml          optional project-local network profiles
  templates/*.yaml         optional project-local guest templates
  opencode/*.json          optional project-local OpenCode fragments
```

The shipped package catalog stays the trusted default. The host baseline
(`platform.yaml`), profiles/templates, base environment layers and the secret
catalog resolve with precedence shipped catalog < user config < project-local
files. The catalog root defaults to packaged data and can be overridden for
development/tests with `SANDBOXSPEC_CATALOG`.

Initialise from the catalog blueprint:

```bash
sandboxspec init --dir /path/to/project [--name NAME] [--template python] [--connection desktop-ssh]
```

`init` detects a starter template (`python`, `golang` or `base`), uses its
`recommended_profiles` plus `local-llm` and `local-only`, creates the minimal
local-only composition and never overwrites an existing manifest. Review it with
`sandboxspec plan` from the project directory.

### Reference resolution

Legacy `projects/<name>.yaml` manifests keep their existing root-relative paths.
In a `.sandbox/sandbox.yaml` manifest:

- `environment.files` entries are relative to `.sandbox/` unless prefixed with
  `catalog:`, which resolves under the shipped/user catalog's `config/`
  directory (user overrides win), e.g. `catalog:environments/base.sbxenv.yaml`.
  Project-local entries must end in `.sbxenv.yaml`.
- `opencode.files` entries are either `catalog:opencode/<file>.json` or
  `opencode/<file>.json` relative to `.sandbox/`.
- `template` and `network.profiles` are names. A name resolves to the catalog
  unless a project-local file exists at `.sandbox/templates/<name>.yaml` or
  `.sandbox/profiles/<name>.yaml`. A project-local file with the same name as a
  catalog entry is rejected as silent shadowing. Project-local profiles and
  templates may `extends` catalog entries.
- Absolute paths, `..` traversal and symlink escapes outside the relevant root
  are rejected. Project config cannot change host baseline settings, hard
  security invariants or the secret catalog.

### Identity, provenance and state

The manifest's `name` is still the native sandbox name and must be unique among
managed projects in the local state store. Receipts record the configuration
layout and absolute project root; loading the same project name from a different
project root is rejected instead of adopting the other project's receipt.
Plans and receipts cover hashes of the resolved manifest, environment layers,
OpenCode intent, template chain and composed network rules, and `verify` reports
drift for each. Runtime state defaults to `~/.local/state/sandboxspec` and is
overridden with `SANDBOXSPEC_STATE`. Use `--project NAME` (or `PROJECT=NAME` with
`make`) for legacy packaged `projects/<name>.yaml` examples.

## Adding a project without code

Create a legacy `projects/<name>.yaml` and its native `projects/<name>.sbxenv.yaml`
(under the catalog in development, or use a project-owned `.sandbox/` manifest
instead), then:

```bash
make plan PROJECT=<name>
make provision PROJECT=<name>
```

Or scaffold a project-owned `.sandbox/` configuration in another repository and
run the `sandboxspec` commands from that directory. Compositions use existing
or project-local template and profile names. New exact profile destinations and
new template packages/checks are data-only changes. New package-manager
mechanisms or trust-boundary behavior may require code and a security review.
