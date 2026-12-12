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

Profiles live in `config/profiles/`. Each rule has an exact destination with an
explicit port. Managed allow rules may not use broad wildcards or CIDR ranges;
deny rules may use wildcards. `reason` is local review metadata and is not passed
to the native command.

- `base` grants nothing.
- `local-llm` allows the exact inference endpoint only.
- `local-only` denies hosted inference endpoints and is required for local-only
  projects; an exact deny suppresses a matching profile allow in the plan.
- `python`, `golang`, `containers`, `os-packages`, `vscode`, `opencode`, `git`
  and `hosted-go` are candidate reviewed profiles. Endpoints change by version,
  region and CDN; verify them during live commissioning.

The plan distinguishes missing desired rules, already-effective rules, inherited
kit/global rules, unmanaged sandbox rules and conflicts. It never removes
administrator, global or other-project rules. A manual rule is drift until the
operator explicitly records or revokes it.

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

Never use `opencode auth export` in automation, plans, backups, logs or receipts.
It prints credentials including secrets. Never copy host `auth.json`,
`opencode.db` or `service.json` into a project or backup.

For local-only projects, deny hosted inference routes and verify with
`sbx policy check`. For hosted projects, use explicit consent
(`allow_hosted_data_transfer: true`), a project-scoped credential and approved
routes. Hosted Go remains blocked until the installed provider ID, auth workflow
and endpoints are verified live.
