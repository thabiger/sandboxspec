# Contracts

**Updated:** 2026-12-20

Schemas and contracts for the five repository-owned configuration objects.
None of these five schemas loosens under `security.mode: warn` — the mode
belongs to the project envelope and only affects host-exposing native
environment fields; every block below stays hard in both modes.

| Object | Location | Schema owner | Closed schema |
|---|---|---|---|
| Platform Baseline | packaged `config/platform.yaml` (+ user override) | packaged catalog / user config | yes |
| Agent Config Fragments | packaged `config/opencode/*.json` (+ user/project overrides) | OpenCode | open at key level; closed at selection, merge and credential checks |
| Network Profile | packaged `config/profiles/<name>.yaml` (+ user/project extensions) | packaged catalog / user config / project | yes |
| Guest Template | packaged `config/templates/<name>.yaml` (+ user/project extensions) | packaged catalog / user config / project | yes |
| Secret Catalog | packaged `config/secrets.example.yaml` | packaged catalog / user config | yes |

---

## 1. Platform Baseline — `config/platform.yaml`

One per repository. Required root blocks: `schema_version: 1`, `sbx`,
`security`, `connection`, `backup`. Inference is project-owned (see section 6).

```yaml
schema_version: 1                     # required, literal 1

sbx:
  settings:
    set:                              # native setting key -> native-typed value
      feature.ssh: {enabled: true, variant: "", variantPayload: ""}
      skills.defaultMode: "off"
    unset: []                         # explicit unsets; unique, disjoint from set
  policy:
    preset: deny-all                  # deny-all | balanced | allow-all (default deny-all)

security:
  assertions:
    sbx:
      settings:                       # independent required effective values
        feature.ssh: {enabled: true, variant: "", variantPayload: ""}
        ssh.agentForwardingEnabled: false
    sandbox:                          # booleans checked against live inspection
      local_only: true
      mountless: true
      loopback_ports_only: true
      host_mcp: false
      shared_skills: false

connection:
  strategy: managed-server            # managed-server | desktop-ssh
  guest_port: 49374                   # 1024..65535 (managed-server)
  host_port_range: [49375, 49474]     # two ports, low <= high

backup:
  retention_count: 3                  # 1..50
  max_archive_gib: 5                  # 1..100
```

**Source:** `src/sandboxspec/config.py` (`load_platform`, `platform_config_path`,
`_user_override`), `src/sandboxspec/settings.py`, `src/sandboxspec/security.py`.

User configuration under `~/.config/sandboxspec/platform.yaml` (or
`SANDBOXSPEC_CONFIG`) overrides the packaged baseline file as a whole; use
`sandboxspec config init` to seed it.

**Contract:**

- Closed schema; unknown keys rejected. Setting keys match
  `^[A-Za-z0-9][A-Za-z0-9_.-]{0,200}$`; values are native-typed and
  serialized by vendor metadata, never hardcoded.
- It declares, it does not store. The reconciler reads
  `sbx settings ls --format json`, falls back to `sbx settings get KEY --json`
  for declared keys missing from the listing (v0.56 `feature.ssh` is hidden
  and is a JSON object), applies only declared `set`/`unset`, re-reads and
  verifies effective values. `unset` is explicit; removing a key from YAML
  does not unset it; set/unset overlap rejected. A rejected vendor key or
  type is an error, with no fallback.
- `security.assertions` are **independent**: never derived from
  `sbx.settings.set`; checked after apply and by `verify`. The `sandbox`
  booleans are the expected default inspection result and (with the host
  settings block) remain hard in both guardrail modes. `mountless: true` remains
  the platform default and cannot be weakened by project config; a project-owned
  `.sandbox/sandbox.yaml` may declare the separate, independently verified
  `workspace.mount: host` contract for exactly its resolved project root (see
  section 6).
- Legacy user `platform.yaml` containing an `inference` block is rejected with
  an actionable error; re-seed with `sandboxspec config init --force`. Host
  baseline no longer declares an inference endpoint.
- Cross-object role: `connection` drives the managed-server connect path and
  default host port; project inference is validated against project-local
  composition and OpenCode JSON.

## 2. Agent Config Fragments — `config/opencode/*.json`

Selected by the project's non-empty `opencode.files` list; every path must
resolve inside the repo under `config/opencode/`.

```json
{
  "$schema": "https://opencode.ai/config.json",
  "model": "local/llama",
  "providers": {
    "local": {
      "name": "Local inference",
      "package": "@opencode/ai/providers/openai-compatible",
      "settings": { "baseURL": "${SANDBOXSPEC_LOCAL_ENDPOINT}" },
      "models": { "llama": { "name": "Local coding model" } }
    }
  }
}
```

**Source:** `src/sandboxspec/opencode.py` (`compose_config`, `deploy_config`),
`src/sandboxspec/config.py` (`load_project`).

**Contract:**

- Vendor-owned vocabulary: `$schema`, providers, models, permissions and any
  other OpenCode keys pass through untouched — no Python field mapping.
- File-level rules: one JSON object per file, <= 1 MB, duplicate keys and
  non-finite numbers rejected; `.jsonc` is accepted by path resolution but
  **rejected at compose time** until a native JSONC parser is used (today:
  `.json` only). Raw text is scanned for credential shapes (`sbx-cs-`,
  `oc_sk_`, `sk-`, `gh[pousr]_`) — hard block in both modes.
- Merge: later files override earlier recursively; objects merge, arrays and
  scalars replace; order is the listed order.
- Provider `settings` string values may contain strict `${NAME}` placeholders
  resolved from project sbxenv variables/built-ins before validation; resolved
  values must still pass credential scanning.
- Local-only invariants: composed `model` must be a string starting with
  `local/`, at least one `settings.baseURL` must exist, and every such resolved
  baseURL must exactly equal the project's resolved `inference.local.endpoint`.
- Deployment: written to `/home/agent/.config/opencode/opencode.json`,
  previous file preserved as `opencode.json.sandboxspec.bak`, existing
  guest config merged under the desired keys so unknown native keys (e.g.
  kit MCP gateway) survive, `chown agent:agent`, `chmod 600`, read back.
  Verification compares only the managed subset; extra guest keys and
  agent-editable drift are reported.

## 3. Network Profile — `config/profiles/<name>.yaml`

`<name>` matches `^[a-z][a-z0-9-]{0,46}$`.

```yaml
schema_version: 1                     # required, literal 1
description: Python package index and artifact hosts.
extends: [base]                       # optional; profile names, parents first

sbx:
  policy:
    allow:
      network:
        - destination: pypi.org:443          # required
          reason: Python package index       # optional in schema; on every shipped rule
    deny:
      network:
        - destination: "*.opencode.ai:443"
          reason: Hosted OpenCode subdomains must not be usable in a local-only project
```

**Source:** `src/sandboxspec/config.py` (`load_profile`, `validate_rule`),
`src/sandboxspec/policy.py` (`compose_profiles`).

**Contract:**

- Rule object allows exactly: `destination` (required), `reason`, `protocol`
  (`tcp|udp|tcp4|tcp6|udp4|udp6`, default `tcp`), `method` (`[A-Z]+` or
  `ANY`), `path` (starts with `/`), `query` (string map).
- Destination grammar: `host` or `host:port` (bracketed IPv6 allowed); no
  scheme, userinfo, whitespace, CIDR or path. Allow rules require an explicit
  port and forbid `*`; deny rules may use a wildcard host and omit the port.
  A destination may use strict `${NAME}` placeholders (no `://`, `@`, `/`,
  whitespace or allow wildcard in the template); it is resolved from project
  sbxenv variables/built-ins and revalidated with the concrete grammar before
  policy composition. Undefined/empty variables fail closed.
- Composition: `extends` expanded recursively parents-first with cycle
  rejection; identical rules de-duplicated with per-profile origin (and
  `project` for inline envelope rules). A deny covering an allow suppresses
  it **and reports the suppression**.
- Not a runtime object: the profile is never handed to `sbx`. Composed rules
  are compared with live native rules — only missing rules and owned stale
  rules are applied; native rule IDs go into the receipt; unknown native
  rules are drift.

## 4. Guest Template — `config/templates/<name>.yaml`

`<name>` matches `^[a-z][a-z0-9-]{0,46}$`.

```yaml
schema_version: 1                     # required, literal 1
description: Python, venv/pip and project-local test tooling.
extends: [base]                       # optional

packages:
  apt: [python3, python3-pip, python3-venv]

checks:
  - argv: ["python3", "--version"]
    echo: true                        # optional, default true

recipes:
  - argv: ["go", "install", "github.com/go-delve/delve/cmd/dlv@v1.27.2"]
    user: agent                       # agent (default) | root
    reason: Pinned Delve release v1.27.2 for VS Code debugging

recommended_profiles: [python]        # optional advisory strings

detect:                               # optional starter auto-detection metadata
  files: [pyproject.toml, "*.sln"]    # relative files/globs; non-empty when detect present
  priority: 10                        # optional non-negative integer, default 0
```

**Source:** `src/sandboxspec/config.py` (`load_template`), `src/sandboxspec/guest.py`
(`resolve_template`).

**Contract:**

- Closed schema; all blocks except `schema_version` optional and default
  empty.
- `detect.files` entries are relative POSIX path patterns with no absolute path,
  empty/`.`/`..` segments, backslashes, or recursive `**`; patterns are
  de-duplicated. `detect.priority` is an integer in `0..1000`. `detect` applies
  only to the template file that declares it and is not inherited through
  `extends`. Auto-detection picks the highest matching priority; a top-priority
  tie is reported with candidate names instead of guessing, and no match falls
  back to `base`.
- `packages.apt` entries match `^[a-z0-9][a-z0-9+.-]+$` — no flags, no
  option-like names.
- Every `argv` is a non-empty list of strings passed verbatim as one argument
  each via `sbx exec`; there is no shell string to parse. `user: root` only
  adds `-u root`.
- `extends` resolved parents-first with cycle rejection; deterministic
  de-duplication (packages by name, checks/recipes by argv tuple, recommended
  profiles by name) preserving order.
- A manifest, not an image or kit: host-side bootstrap probes the guest
  (Debian, user `agent`, arm64 or x86_64), installs packages, runs checks,
  executes recipes in the disposable guest.

## 5. Secret Catalog — `config/secrets.example.yaml`

```yaml
schema_version: 1
catalog:
  local-gateway-example:              # entry name: ^[a-z][a-z0-9-]{0,46}$
    service: local-inference          # required string
    source:
      mode: interactive               # OR: ref: op://vault/item/api-key
    allowed_projects: [demo-api, demo-go, local-only]

  provider-example:
    service: anthropic
    source:
      ref: op://vault/item/api-key   # op:// or awssm:// only
    allowed_projects: [hosted-go]
```

**Source:** `src/sandboxspec/config.py` (`load_secrets_catalog`), `src/sandboxspec/security.py`.

**Contract:**

- Closed schema; the only allowed keys are `service`, `source{ref|mode}`,
  `allowed_projects`. There is no `value` field and the loader never resolves
  a secret.
- `source`: `ref` must start with `op://` or `awssm://`; otherwise
  `mode: interactive` is the only accepted alternative. `allowed_projects`
  entries must be valid project names (default empty).
- The project envelope only names entries in `secrets.references`; native
  `sbx secret` owns creation, scope and runtime resolution. A catalog entry
  grants nothing by itself.
- **Current limitation:** automated enforcement is
  narrower than the declared intent. For `local-only` projects, the S11 check
  (hard in both modes) blocks unknown catalog entries and entries whose
  `service` is not `local-inference`. For hosted projects, references are
  not automatically cross-checked, and `allowed_projects` is validated
  metadata that no code compares against the consuming project yet.

## 6. Project-Owned Workspace — `.sandbox/sandbox.yaml`

**Source:** `src/sandboxspec/config.py` (`load_project`, `resolve_config_reference`,
`resolve_named_config`, `discover_workspace_project`), `src/sandboxspec/scaffold.py`.

**Contract:**

- Catalog lookup precedence is packaged shipped data < user catalog overlay
  (`~/.config/sandboxspec/`, override `SANDBOXSPEC_CONFIG`; also XDG-aware) <
  project-local files. The packaged catalog root defaults to package data and
  can be overridden with `SANDBOXSPEC_CATALOG` for development/tests. A user file
  with the same name/relative path replaces the shipped file entirely (no field
  merge, no fallback to shipped on invalid override); `--list-*` and scaffolding
  discovery use the same layered catalog view and report provenance.
- The manifest uses the same closed composition schema as `projects/<name>.yaml`;
  `name` is validated and is the native sandbox name.
- Project `inference` accepts `mode` (`local-only`, `hosted`, or legacy
  `hosted-go`), `allow_hosted_data_transfer`, and optional `local` with
  `endpoint` and `model_id`. Local-only requires `local.endpoint` and
  `allow_hosted_data_transfer: false`; hosted modes require consent `true`.
  `local.endpoint` is an absolute http(s) URL without credentials, literal or a
  strict `${NAME}` reference resolved from project sbxenv `env:` layers. The
  resolved endpoint and built-ins (`SANDBOXSPEC_LOCAL_ENDPOINT` = resolved URL,
  `SANDBOXSPEC_LOCAL_DESTINATION` = exact `host:port`) drive `local-llm`, local
  OpenCode baseURL validation, S11 hosted-target rejection and plan/receipt
  hashes.
- Scaffolding defaults to `inference.local.endpoint: "${LLM_ENDPOINT}"` and
  seeds `env.LLM_ENDPOINT: http://127.0.0.1:11434/v1` in the generated project
  sbxenv layer. `--llm-endpoint` accepts a literal URL or `${NAME}` reference;
  literals and non-default references are not seeded, and unseeded references
  are reported after creation. Hosted mode without `--llm-endpoint` writes no
  local block and no env seed.
- Variable interpolation contract: `${NAME}` only (`^[A-Z][A-Z0-9_]*$`),
  single-pass, no expressions/nesting/defaults; sources are the ordered project
  `sbxenv` `env:` layers (later wins; reserved built-in names rejected in env;
  never host process env or secrets). Allowed in `inference.local.endpoint`,
  profile/project rule `destination` and OpenCode provider `settings` strings;
  never in keys, decisions, modes/consent, security assertions, secret refs or
  environment structure. Environment values are guest-visible, never secrets.
  Plans display templates and resolved values with provenance; changing sbxenv
  changes environment hashes and drift.
- Project-local references resolve only inside `.sandbox/`; `catalog:` references
  resolve inside the effective catalog's `config/` directory (user overrides win
  over packaged files). Absolute paths, `..` and symlink escapes are rejected.
- OpenCode fragments must be `catalog:opencode/<file>.json` or
  `opencode/<file>.json` under `.sandbox/`.
- Template and profile names resolve from the shipped catalog with the user
  catalog overlay replacing same-name shipped entries, and project-local entries
  only when no catalog or user entry has that name; sharing a catalog/user name
  from project-local `.sandbox/` is rejected as shadowing.
- Receipt provenance records layout and project root; a receipt from another
  project root with the same name is rejected. Config hashes include manifest,
  environment layers, OpenCode intent, resolved template chain and composed
  network rules; legacy receipts without the newer fields report `SKIP`/drift
  checks only where fields exist.
- Workspace mount contract: `workspace.mount` is `none` (default, mountless) or
  `host`. Mountless keeps an explicit safe guest `workspace.directory` beneath
  `/home/agent` and `git.mode` in `init|clone|empty`. Host mount is allowed only
  in project-owned `.sandbox/` manifests, omits `workspace.directory` (the
  resolved project root is derived), requires `git.mode: existing` (default),
  and rejects filesystem-root/home project roots. The native layer must declare
  `workspace` resolving exactly to the project root without variable
  expressions or clone mode; no extra workspaces/mounts are allowed in host
  mode. Native inspection must report that root as workspace and effective
  working directory (hard in both modes); receipts record the mount contract and
  changing it is a recreation-required difference. Host-mounted backups skip
  source (`workspace_backup: host-skipped`, `archive: null`, only sessions and
  configuration categories); restore refuses host-skipped manifests and
  host-mounted targets.
