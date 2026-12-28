# sandboxspec

**Sandbox as Code for AI coding agents.**

Give every project its own isolated AI development environment — without configuring it by hand.

AI coding agents need freedom to install dependencies, run commands, build containers and test applications. You shouldn't have to choose between giving them that freedom and keeping your workstation protected.

**Sandboxspec makes sandbox provisioning quick and reliable by composing project-specific environments from a catalog of predefined, reusable building blocks.** Define what a project needs, review the plan, and provision a configured environment using Docker Sandboxes. Then get back to coding with the tools you already use.

## See it in action

**From zero to a working AI agent environment in under two minutes.**

<!-- YOUTUBE_DEMO: replace the placeholder below with a clickable thumbnail.
[![Watch the Sandboxspec demo](https://img.youtube.com/vi/VIDEO_ID/hqdefault.jpg)](https://www.youtube.com/watch?v=VIDEO_ID)
-->

*YouTube demo link to be added.*

In this demo, we start with an empty project directory, provision and verify the sandbox, connect via VS Code and OpenCode, and let the agent build, run and commit a simple web application.

> The provisioning time is from the demo, not a guarantee. First-time setup, image availability and connectivity can affect it.

## Why sandboxspec?

- **Reusable configuration.** Select reviewed environment layers, guest templates, network profiles and agent configuration fragments instead of repeating a long setup procedure for every project.
- **A sandbox contract next to your code.** Each project owns its `.sandbox/` configuration. Version it, review changes and share it with contributors.
- **Isolation without a new development workflow.** Give the agent its own Docker Sandboxes microVM, with scoped network access and a private Docker daemon. Work with VS Code, OpenCode, SSH, Git and Docker Compose as usual.
- **Manage the entire lifecycle.** Review before provisioning, verify the live environment, reconcile supported changes, and back up, restore or remove environments explicitly.

Sandboxspec is **not another sandbox runtime** or an agent framework. It is a lightweight management layer on top of native Docker Sandboxes that keeps the vendor's commands and configuration formats in your workflow.

## How it works

![One reusable catalog, project-specific sandbox contracts and independent Docker Sandboxes microVMs](docs/images/sandbox-as-code.png)

Each project selects four kinds of building blocks:

| Building block | What it defines |
| --- | --- |
| Environment files | Native sandbox resources, kits and port mappings |
| Guest templates | Toolchain, packages, installation recipes and checks |
| Network profiles | Explicit network access rules |
| Agent config fragments | Native OpenCode settings: providers, models and permissions |

A small project envelope brings them together. For example, a **short excerpt** from a Python project contract could look like this:

```yaml
# .sandbox/sandbox.yaml
# Illustrative excerpt; sandboxspec init generates a complete contract.
environment:
  files:
    - catalog:environments/base.sbxenv.yaml
    - catalog:environments/python.sbxenv.yaml
    - demo-api.sbxenv.yaml
template: python
network:
  profiles: [base, python, local-llm, local-only]
opencode:
  files:
    - catalog:opencode/base.json
    - catalog:opencode/local.json
```

The packaged catalog is ready to use and can be extended with your own templates and profiles. Host settings and credential metadata remain separately managed. Sandboxspec resolves the references, uses native mechanisms to provision the environment and verifies the effective state.

## Get started

**Current backend:** local Docker Sandboxes on macOS (Apple Silicon). Install the standalone `sbx` runtime and sign in first; Docker Desktop is not required. See the [installation guide](docs/installation.md) for native prerequisites and first-time setup.

```bash
uv tool install sandboxspec
# or: pipx install sandboxspec
```

### 1. Prepare the host

Once per host, establish and review the common security baseline before provisioning project environments. `host apply` changes host-global settings after your confirmation.

```bash
sandboxspec config init
sandboxspec discover
sandboxspec host plan
sandboxspec host apply
sandboxspec host check
```

The default host contract lives at `~/.config/sandboxspec/platform.yaml`. See [host setup](docs/installation.md#first-host-baseline) for details.

### 2. Create a project sandbox

From the project directory, select a template, inference mode, network profiles and workspace configuration:

```bash
sandboxspec init --interactive
```

Review the generated `.sandbox/sandbox.yaml` and native environment layer. Local inference is the default: configure a model endpoint reachable from the sandbox, or explicitly select hosted inference and configure the provider and access rules. See [configuration](docs/configuration.md).

```bash
sandboxspec plan       # Review the intended changes
sandboxspec provision  # Confirm and provision
sandboxspec verify     # Inspect the resulting native state
sandboxspec connect    # Get native connection instructions
```

That's it. Continue working with your normal tools, inside the sandbox.

## Change the contract, not the setup procedure

As a project evolves, change its contract or referenced building blocks, review the changes and apply supported updates to the existing environment:

```bash
sandboxspec plan
sandboxspec reconcile
sandboxspec verify
```

Network policy, guest package installation and agent configuration can be reconciled in place. Changes to native environment layers, workspace mounts, inference configuration or connection strategy require explicit migration. Unknown or conflicting native changes are reported for review. Sandboxspec never automatically deletes and recreates an environment, and guest reconciliation does not uninstall removed packages automatically.

Backup, restore and removal are available as explicitly reviewed lifecycle operations. See [workflows](docs/workflows.md) and [backup and recovery](docs/backup-and-recovery.md).

## The security boundary stays native

Docker Sandboxes provides the isolation and runtime enforcement. Sandboxspec manages reviewed intent, applies native configuration and checks what the native tools report. Its default design starts with deny-all egress, mountless workspaces and local-only inference, with additional access introduced explicitly through reviewed configuration.

- Host configuration and project contracts are separate management domains.
- Security assertions inspect effective native state independently of the desired contract.
- Mutating operations require reviewed plans and confirmation; verification is on demand, not continuous monitoring.
- Explicit host-project mounts are supported, but give the guest access to that project directory. Hosted inference and other reviewed exceptions have different risk profiles.

Isolation and allowlisting are not a guarantee against every form of misuse. See the [security model](docs/security-model.md) and [network and secrets](docs/network-and-secrets.md) for guardrails, limitations and the threat model.

## Documentation

| I want to… | Read |
| --- | --- |
| Install and configure Sandboxspec | [Installation](docs/installation.md) |
| Customize my catalog or project contract | [Configuration](docs/configuration.md) · [Schemas and contracts](docs/contracts.md) |
| Manage the environment lifecycle | [Workflows](docs/workflows.md) · [Backup and recovery](docs/backup-and-recovery.md) |
| Understand the security boundary and credentials | [Security model](docs/security-model.md) · [Network and secrets](docs/network-and-secrets.md) |
| Use native development tools | [OpenCode Desktop](docs/opencode-desktop.md) · [VS Code and Compose](docs/vscode-and-compose.md) |
| Diagnose a problem or check compatibility | [Troubleshooting](docs/troubleshooting.md) · [Compatibility](docs/compatibility.md) |
| Understand or contribute to the implementation | [Architecture](docs/architecture.md) · [Testing](docs/testing.md) · [Contribution rules](AGENTS.md) |

## Development

```bash
./install.sh   # Local .venv and editable package; no native changes
./check.sh     # Strict quality gates and tests
```

See the [architecture](docs/architecture.md) and [testing documentation](docs/testing.md) for the module layout, test suites and contribution requirements.