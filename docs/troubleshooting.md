# Troubleshooting

## SSH

```bash
sbx settings get feature.ssh --json
sbx settings get ssh.agentForwardingEnabled
sbx setup ssh
ssh -G demo-api.sbx
ssh -o ForwardAgent=no demo-api.sbx
```

`feature.ssh` is a JSON object in v0.56.0. If it is disabled:

```bash
sbx settings set feature.ssh '{"enabled":true,"variant":"","variantPayload":""}'
sbx daemon restart
sbx setup ssh
```

Keep `StrictHostKeyChecking` enabled. First use may require an explicit
trust-on-first-use check. Do not disable host-key verification.

## Vim / PATH / alternatives

If `dpkg` says Vim is installed but the shell cannot find it:

```bash
command -v vim
dpkg -L vim | head
ls -l /usr/bin/vim.basic /usr/bin/vim /etc/alternatives/vim
update-alternatives --display vim
```

If a valid binary exists and alternatives are broken, use the narrow distro
repair (`update-alternatives --auto vim` or supported registration). Do not add a
blanket symlink or PATH workaround. `make verify` reports the guest check output;
the reference guest currently has `/usr/bin/vim` (Vim 9.1) working.

## Guardrail modes and native kits

Default `security.mode: enforced` blocks host-exposing native `sbxenv.yaml`
fields (`workspace`, `mounts`, `lifecycle`, `mcp`, bindings, literal/command
secrets, passthroughs, non-loopback ports). The exception is a project-owned
`.sandbox/sandbox.yaml` with an explicit `workspace.mount: host` contract: the
native layer's `workspace` declaration must resolve exactly to the project root
(`workspace: ..` from `.sandbox/<name>.sbxenv.yaml`), the plan shows a
host-workspace notice, and `make verify` requires native inspection to report the
project root as both workspace and effective working directory. If it reports a
mismatch, mountless, extra host/runtime mount or unexpected working directory,
verification fails; fix the native `workspace` path or recreate with
`sandboxspec init --host-workspace`. Use `workspace.mount: host` for host-mounted
source; backups skip host-owned source and restore refuses host-mounted targets
and host-skipped backups.

To use another vendor feature deliberately, set `security.mode: warn` in
`projects/<name>.yaml`, re-run `make plan PROJECT=<name>` and review the **Risk
warnings** and declared kits before confirming. `make verify` reports
mode-accepted findings as warnings and lists all inherited/kit policy rules; fix
the config or switch back to `enforced` to restore hard blocks. Custom
`sandboxOptions.template`/`profile` images may fail guest bootstrap if they lack
the expected Debian/apt/agent assumptions.

Remember that a host-mounted workspace exposes host project files writable to the
guest agent, including `.git/hooks`, build scripts and editor tasks. Treat the
project directory as untrusted before running host-side commands; backups contain
sessions/configuration only and no source archive.

## Network / DNS / TLS / BuildKit

```bash
sbx policy ls demo-api --wide
sbx policy log demo-api
sbx policy check network --sandbox demo-api pypi.org:443 --json

# inside the guest
getent ahosts pypi.org
curl -I --connect-timeout 5 https://pypi.org/simple/
docker build --progress=plain -t smoke -f Dockerfile.smoke .
```

A timeout is not proof of a policy denial. Check effective policy, DNS, raw TCP,
HTTP proxy, TLS/CA, registry auth, redirects, package manager and BuildKit
separately. Successful guest `curl` does not prove nested container/build
networking. Never fix a dependency failure with allow-all, `--network=host`,
disabled TLS verification or a host Docker socket.

## Desktop / server / port conflicts

```bash
# guest
opencode service status
opencode service get

# host
lsof -nP -iTCP:49375 -sTCP:LISTEN
```

Use one server strategy per project. Do not start a second server to repair a
connection. If Desktop SSH is used, reconnect in the app rather than maintaining
an unnecessary tunnel.

## Model / auth mismatch

```bash
# guest
opencode models
opencode auth list --format json

# host read-only metadata
sbx secret ls --json
```

`opencode auth export` prints secrets and must not be used. Never copy host auth
state. Verify the native local provider `baseURL` and model ID against the project
`inference.local.endpoint` (or the project `sbxenv` `env:` layer supplying its
`${VAR}`); the automation rejects a disagreement.

## Host baseline

```bash
make discover
make plan
make check
```

`make check` is read-only and exits non-zero on mandatory effective-setting or
global-deny failures. `make apply` never restarts the daemon automatically.
