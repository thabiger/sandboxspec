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

## Install the automation

```bash
./install.sh
```

`install.sh` selects Python 3.12+ (3.13 is the tested interpreter), creates a
user-local `.venv`, installs `requirements.lock`, writes the
`.venv/bin/ai-workspace` wrapper and prints next steps. It does not create
environments, use Homebrew, touch the daemon, open a GUI or store credentials.

To use the cwd-oriented command from any project repository:

```bash
export PATH="/path/to/ai-agent-sandbox/.venv/bin:$PATH"
cd /path/to/your-project
ai-workspace init
ai-workspace plan
```

`ai-workspace host plan|check|apply` targets the global host baseline from any
directory. Project commands discover the nearest ancestor `.sandbox/workspace.yaml`
or fall back to legacy `projects/<name>.yaml` with `--project NAME`.

## First host baseline

```bash
make discover     # read-only evidence, including settings/policy metadata
make plan         # review host-global settings and mandatory assertions
make apply        # explicit confirmation; no daemon restart is automatic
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

## Uninstall

Removing this repository and its `.venv` does not remove sandboxes, native
settings, policies, secrets or OpenCode data. Use the native tools explicitly if
you intend to change those. `make remove PROJECT=...` is the guarded removal
workflow for managed projects; direct `sbx rm` remains available to the operator
but bypasses backup checks.

See `docs/configuration.md` and `docs/troubleshooting.md` for the native
counterparts.
