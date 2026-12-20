# Installation

## Prerequisites (operator-run)

The automation never installs or upgrades native tools, modifies global policy,
restarts the daemon, logs in or creates a sandbox during installation.

```bash
brew trust docker/tap
brew install docker/tap/sbx
sbx login
sbx version
```

Docker Desktop is not required for the standalone `sbx` runtime. The guest has
its own private Docker daemon; the host Docker socket must not be exposed to a
guest.

Optional native tools used by the workflows and documentation:

```bash
ssh -V
code --version
opencode --version
```

## Install the package

Install the published package with an isolated tool environment:

```bash
uv tool install sandboxspec
# or
pipx install sandboxspec
# or in an existing virtual environment
python -m pip install sandboxspec
```

The package includes the shipped catalog (`platform.yaml`, profiles, templates,
native environment layers, OpenCode JSON fragments and example projects). No
repository checkout is required for normal use.

## User host configuration

The shipped platform defaults are examples, including a documentation-only local
inference endpoint (`192.0.2.10`). Seed user configuration before relying on local
inference or host-specific settings:

```bash
sandboxspec config init
sandboxspec config init --endpoint http://192.0.2.10:1234/v1
sandboxspec config path
```

This creates/updates files under `~/.config/sandboxspec/` (override the location
with `SANDBOXSPEC_CONFIG` or `XDG_CONFIG_HOME`). The directory is also a user
catalog overlay for custom templates, profiles, environment layers and OpenCode
fragments; a user file with the same name replaces the shipped file entirely,
while project `.sandbox/` files remain confined to the project. Runtime state
defaults to `~/.local/state/sandboxspec` and can be overridden with
`SANDBOXSPEC_STATE`.

## Quick start

From any project directory:

```bash
sandboxspec init
sandboxspec plan
sandboxspec provision
sandboxspec verify
```

`sandboxspec host plan|check|apply` targets the global host baseline from any
directory. Project commands discover the nearest ancestor `.sandbox/sandbox.yaml`
or fall back to legacy packaged `projects/<name>.yaml` with `--project NAME`.

## First host baseline

```bash
sandboxspec discover     # read-only capability evidence
sandboxspec host plan    # review host-global settings and mandatory assertions
sandboxspec host apply   # explicit confirmation; no daemon restart is automatic
sandboxspec host check   # mandatory assertions
```

If a setting requires a daemon restart, the plan says so and stops. After
reviewing affected projects, run the native command yourself:

```bash
sbx daemon restart
```

`feature.ssh` is enabled in the tested baseline. If the daemon endpoint is ever
disabled again:

```bash
sbx settings set feature.ssh true
sbx daemon restart
sbx setup ssh
```

Do not disable host-key verification.

## Development install from source

```bash
./install.sh          # creates .venv, installs requirements and editable package
make test
make lint
```

`install.sh` selects Python 3.12+ (3.13 is the tested interpreter). It does not
create environments, use Homebrew, touch the daemon, open a GUI or store
credentials.

## Uninstall

Removing the package or a development checkout does not remove sandboxes, native
settings, policies, secrets or OpenCode data. Use the native tools explicitly if
you intend to change those. `sandboxspec remove` is the guarded removal workflow
for managed projects; direct `sbx rm` remains available to the operator but
bypasses backup checks.

See `docs/configuration.md` and `docs/troubleshooting.md` for the native
counterparts.
