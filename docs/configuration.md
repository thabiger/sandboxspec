# Configuration

## Native data stays native

The repository does not duplicate Docker Sandboxes or OpenCode schemas.

| File | Purpose |
|---|---|
| `config/platform.yaml` | owned host-baseline envelope using native `sbx.settings` keys |
| `config/environments/*.sbxenv.yaml` | official native environment files; passed to `sbx env` |
| `config/opencode/*.json` | native OpenCode configuration fragments |
| `config/profiles/*.yaml` | reviewed network rule composition |
| `config/templates/*.yaml` | guest package/check/recipe manifests |
| `projects/<name>.yaml` | small composition envelope only |
| `config/secrets.example.yaml` | metadata/references, never secret values |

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

Mode-dependent native features are:

- `workspace`, `additionalWorkspaces`, `mounts`, `sandboxOptions.mounts`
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
`opencode.json.ai-workspace.bak`. The local `baseURL` must agree with
`platform.inference.local.endpoint`, so the endpoint is not duplicated silently.

Add provider/model/permission properties directly in JSON; no Python provider or
model mapping exists. Never put raw API keys in this file.

## Adding a project without code

Create `projects/<name>.yaml` and its native `projects/<name>.sbxenv.yaml`, then:

```bash
make plan PROJECT=<name>
make provision PROJECT=<name>
```

The composition must use an existing template and profile names. New exact
profile destinations and new template packages/checks are data-only changes.
New package-manager mechanisms or trust-boundary behavior may require code and a
security review.
