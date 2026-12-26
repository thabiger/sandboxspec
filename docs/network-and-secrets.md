# Network and secrets

## Network policy

Docker Sandboxes enforces egress. The repository composes reviewed profiles into
sandbox-scoped native rules and tracks only rule IDs it actually added.

```bash
sbx policy ls demo-api --wide
sbx policy log demo-api
sbx policy check network --sandbox demo-api pypi.org:443 --json
sbx policy allow network --sandbox demo-api files.pythonhosted.org:443
sbx policy rm network --sandbox demo-api --id RULE_ID
```

Profiles ship in the packaged catalog under `config/profiles/` and may be
extended in user config or a project's `.sandbox/profiles/`. Each rule has an exact destination with an
explicit port. Managed allow rules may not use broad wildcards or CIDR ranges;
deny rules may use wildcards. `reason` is local review metadata and is not passed
to the native command.

- `base` grants nothing.
- `local-llm` allows the exact resolved project `inference.local.endpoint`
  destination only (catalog profile uses the built-in `SANDBOXSPEC_LOCAL_DESTINATION`
  variable).
- `local-only` denies hosted inference endpoints and is required for local-only
  projects; an exact deny suppresses a matching profile allow in the plan. A
  local-only project whose resolved local endpoint targets a hosted inference host
  is rejected by S11.
- `python`, `golang`, `containers`, `os-packages`, `vscode`, `opencode`, `git`
  and `hosted-go` are candidate reviewed profiles. Endpoints change by version,
  region and CDN; verify them during live commissioning.
- `vscode` covers the VS Code Server download, `containers` the Docker Hub layer
  CDNs, and `python` also the marketplace hosts of the `ms-python` publisher
  (Python, Pylance, debugpy). Extension hosts are per publisher because allow
  rules cannot use wildcards; add another publisher's two
  `<publisher>.gallery.vsassets.io:443` / `<publisher>.gallerycdn.vsassets.io:443`
  hosts in the project's `network.allow`.

The plan distinguishes missing desired rules, already-effective rules, inherited
kit/global rules (listed in full, never truncated), unmanaged sandbox rules and
conflicts. It never removes administrator, global or other-project rules. A
manual rule is drift until the operator explicitly records or revokes it.
Declared native kits are passed through to the vendor, shown in the reviewed
plan and recorded in the receipt; explicit project denies still supersede
kit-granted routes and effective decisions are verified with `sbx policy check`.

## DNS, package managers and nested builds

Diagnose in layers, not by widening access:

```bash
# host
sbx policy ls demo-api --wide
sbx policy log demo-api

# guest
getent ahosts pypi.org
curl -I --connect-timeout 5 https://pypi.org/simple/
docker build --progress=plain -t smoke -f Dockerfile.smoke .
```

A timeout alone does not prove a policy deny. A failed DNS lookup may be the
intended result. Successful `curl` in the guest shell does not prove nested
container/build networking. Never fix a dependency failure with `allow-all`,
`--network=host`, disabled TLS verification or a host Docker socket.

## Secrets

Use native `sbx secret` scopes. The catalog in `config/secrets.example.yaml` is
metadata and authorization only; it never contains values.

- A catalog entry grants nothing by itself.
- A project-scoped native secret is explicitly provisioned for one named sandbox.
- A global secret may be usable by multiple sandboxes. Do not create one by default.
- A guest-visible application secret is readable by relevant guest processes.
- Proxy mediation keeps the real value out of the guest, but it does not prevent
  misuse of the granted authority.
- Literal/command secret sources and credential bindings are blocked in default
  `enforced` mode. An explicit `security.mode: warn` contract allows them with
  reviewed warnings; secret values are redacted from plans, receipts and evidence.

Never use `opencode auth export` in automation, plans, backups, logs or receipts.
It prints credentials including secrets. Never copy host `auth.json`,
`opencode.db` or `service.json` into a project or backup.

For local-only projects, deny hosted inference routes and verify with
`sbx policy check`. For hosted projects, use explicit consent
(`allow_hosted_data_transfer: true`), a project-scoped credential and approved
routes. Hosted Go remains blocked until the installed provider ID, auth workflow
and endpoints are verified live.

### Rescoping an existing custom secret (operator-run)

Native `sbx v0.56.0` cannot copy an existing custom secret to another scope
without re-entering the value. `sbx secret set-custom --sandbox example-sandbox
--placeholder <existing>` prompts for the secret value and fails under
`--no-input`. Do not extract the value from native storage or paste it into
automation, chat or logs.

The safe operator procedure is:

```bash
sbx secret ls --json   # inspect scope, target and placeholder metadata
# 1. create the sandbox-scoped credential, entering the value interactively:
sbx secret set-custom --sandbox example-sandbox --host opencode.ai --env OPENCODE_API_KEY
# 2. verify it is scoped to example-sandbox and still works there
sbx secret ls --json
sbx inspect example-sandbox
# 3. only then remove the global mapping:
sbx secret rm --placeholder <global-placeholder>
# rerun make verify for every local-only project
```

After rescoping, rerun verification for every local-only project. Local-only
projects must have effective sandbox-scoped denies and must not rely on a global
credential. A deny is the enforceable control; a placeholder may still be present
in an already-created sandbox.

