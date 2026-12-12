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

### Forbidden in managed v1 files

The validator explicitly rejects host-executing or host-exposing fields:
`workspace`, `additionalWorkspaces`, kit `mounts`, `lifecycle`, MCP declarations,
credential `bindings`, explicit kit additions, literal/command secret sources,
GPU/USB/display passthrough, writable environment files, FUSE access and
non-loopback port publication. Unknown safe native fields pass through to the
vendor; a new trust-boundary capability requires explicit review.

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
