# AGENTS.md — working rules for this repository

This file is guidance for coding agents and humans changing the `sandboxspec`
repository. It is not a release note. Keep it current when the architecture or
documentation rules change.

## What this repository is

A thin, native-first configuration and automation layer for local Docker
Sandboxes on macOS. Docker Sandboxes, SSH, VS Code, OpenCode, Git and Docker
remain the primary tools. The repository owns composition, approval binding,
ownership records and independent verification.

Read in this order:

1. `README.md`
2. `docs/architecture.md`
3. `docs/configuration.md`, `docs/contracts.md`
4. `src/sandboxspec/data/config/platform.yaml`, `src/sandboxspec/data/projects/demo-api.yaml`
5. `src/sandboxspec/bootstrap.py`, `src/sandboxspec/domain/network.py`,
   `src/sandboxspec/services/project_context.py`, `src/sandboxspec/adapters/native_runner.py`

## Non-negotiable engineering rules

1. **Native first.** Use `sbx env/settings/policy/secret/port`, SSH, VS Code,
   OpenCode, Git and Docker directly. Do not duplicate vendor schemas.
2. **No shell execution from automation.** Build argv vectors. Use shell syntax
   only for redacted human display.
3. **No cloud fallback.** Reject `--cloud` and cloud environment selection.
4. **Enforced by default.** Mountless guest workspaces, loopback ports and no host
   command execution are the default `security.mode: enforced` contract. A
   project-owned `.sandbox/sandbox.yaml` may declare the first-class
   `workspace.mount: host` contract for exactly its resolved project root (derived
   directory, `git.mode: existing`, native `workspace` resolving to that root,
   exact inspection match, source skipped in backups, no restore target/backup).
   Other host-exposing native vendor features require an explicit project-level
   `security.mode: warn` and are allowed only with reviewed warnings; modify
   host-facing behavior with that understanding.
5. **No silent permission widening.** If a route, credential, mount or vendor
   option is not verified, block and report it in enforced mode, or report a
   mode-accepted warning in warn mode. Always-hard safeguards (cloud rejection,
   argv execution, path safety, secret redaction and project policy convergence)
   are never waived.
6. **Native state is authoritative.** Receipts record intent and ownership only.
7. **Reviewed plans use `src/sandboxspec/domain/plan.py`.** Do not invent a new ad-hoc plan hash.
8. **Commands are thin.** Behavior belongs in `src/sandboxspec/`; command modules
   under `src/sandboxspec/entrypoints/commands/` parse arguments, print reviewed plans, confirm
   and map errors to exit codes.
9. **Tests are required for failure modes.** Add a regression test for every new
   native behavior or live compatibility bug.
10. **Never place credentials, pairing links, service passwords or raw logs in
    config, receipts, evidence, tests, docs or Git.**

## Documentation rules

These rules exist because the repository previously had module docs but only a
small, inconsistent subset of public API docstrings. Future changes must not
repeat that.

### Module docstrings

Every Python module gets a one-line purpose statement. Add a short trust/safety
note only when the module has security-relevant behavior. Example:

```python
"""Safe loading and validation for the trusted management configuration."""
```

`__init__.py` files may be empty and are exempt.

### Public API docstrings

Every **public** class, method and function in `src/sandboxspec/` gets a docstring. This
includes dataclasses and public methods on `Runner`, `StateStore`, `PolicyPlan`,
etc. A public symbol is one whose name does not start with `_`.

For small utilities a one-line docstring is enough:

```python
def file_sha256(path: str | Path) -> str:
    """Return the SHA-256 digest of a file."""
```

For stateful or security-relevant functions, document the contract, not the
types:

```python
def apply_settings(...) -> ApplyResult:
    """Apply reviewed native setting changes and verify convergence.

    Re-reads metadata immediately before mutation to reject stale plans,
    executes only ``sbx settings set/unset``, then re-reads effective state.

    Args:
        runner: Trusted native command runner.
        changes: Reviewed setting changes.
        confirmed: Caller approved the exact reviewed plan.
        extra_keys: Declared hidden settings to query per key.

    Returns:
        Applied/skipped changes and post-apply metadata.

    Raises:
        SecurityBlock: Confirmation is missing or an env override blocks apply.
        ConflictError: The plan is stale or the effective value does not converge.
    """
```

### Dataclasses and result objects

Public dataclasses get a class docstring explaining what the object represents.
Add comments to fields whose meaning is not obvious from the name/type, especially
security or native-identity fields.

### Scripts

Scripts keep their module docstring. Public entry functions such as `main`,
`main_plan`, `main_apply` and `discover` get a one-line docstring. Private CLI
helpers (`_...`) need a docstring only when the behavior is non-obvious.

### Private helpers and comments

Private helpers do not require docstrings. Add one when the behavior is
surprising, security-relevant or easy to misuse. Use comments to explain **why**
(native quirk, safety decision, version-specific behavior), not to restate code.

### What not to write

Do not add docstrings that merely restate a name or type:

```python
def project_name(value):  # bad
    """Return project name."""
```

Do not claim a function is pure when it mutates native state or guest files.
Document side effects: native commands, file writes, locks, network access.

## Docstring style

Use Google-style sections for nontrivial functions:

- `Args:`
- `Returns:`
- `Raises:`
- `Side effects:` when relevant

First line: short summary ending with a period. Leave a blank line before a
multi-line description. Keep line length within the project’s 100-character limit
(`[tool.ruff] line-length = 100`).

## Enforcement

The project enables Ruff’s pydocstyle rules for `src/sandboxspec/` (tests are
exempt). Run all strict gates first, then single checks as needed:

```bash
./check.sh   # or make check: format, lint, types, imports, complexity, tests
make lint    # Ruff lint only
make test    # pytest only
```

`./check.sh` has no report-only mode and no import-linter ignore exemptions.
Permanent Ruff exceptions are limited to the test policy
(`S101`/`PLR2004`/`ANN`/`ARG`/`D`), CLI output and flags in `entrypoints/`
(`T201`; `FBT001`/`FBT002` in `entrypoints/cli*`), and the CLI contract tests
(`tests/contracts/**`). Add a narrow inline `# noqa: CODE  reason` only when a
change would harm clarity.

If a new public symbol is intentionally undocumented, do not add a blanket ignore.
Either document it or explain the exception in this file.

## Testing rules

- Use `tests/fake_runner.py` for deterministic native-tool tests.
- Add integration coverage when a change affects real CLI command behavior.
- Never make `make test` touch the real daemon, network, keychain, personal
  config or a real sandbox.
- Live tests are opt-in under `tests/live/` and must use disposable resources.
- A skipped mandatory live test blocks a fully verified release claim.

## Change checklist

Before committing:

- [ ] Public API docstrings added or updated.
- [ ] Module docstrings updated if responsibilities changed.
- [ ] `./check.sh` clean (all strict gates; `make check` equivalent).
- [ ] `make lint` and `make test` clean when running single checks.
- [ ] Security implications reviewed (S01–S12).
- [ ] No secrets or raw logs in the diff.
- [ ] Architecture and configuration docs updated if a flow, configuration
      contract or module boundary changed.

## Current module boundaries

The package uses layered architecture with explicit ports. Import direction is
`domain/` ← `services/` ← `adapters/` and `entrypoints/`; `bootstrap.py` is the
composition root that wires adapters to services from one `config.py` settings
snapshot. `domain/` is pure rules and models, `services/ports.py` owns
domain-language `Protocol` ports, `services/` holds use cases, `adapters/`
implements ports through native processes/files/state, and `entrypoints/` stays
thin (parse, invoke one use case, format and map errors).

The enforced `import-linter` contracts in `pyproject.toml` match these boundaries
without `ignore_imports` exemptions: the layer direction is
`entrypoints -> bootstrap -> adapters -> services -> domain`; `domain/` and `services/`
forbid config/bootstrap/adapters/entrypoints and framework/I/O modules including all
`urllib` (pure URL parsing lives in `domain/urls.py`); entrypoints never import
adapters or config directly; and only `bootstrap.py` imports `config.py` directly.

Use these boundaries when placing new code:

- `src/sandboxspec/config.py` — immutable `AppSettings` snapshot, settings scope and UTC helpers.
- `src/sandboxspec/bootstrap.py` — composition root; builds adapters, ports, services and the per-invocation `App`.
- `src/sandboxspec/domain/` — pure models and rules: errors, catalog, values, variables,
  `urls.py` pure URL parsing, guardrails, plan, project specs, settings metadata, network policy,
  environment, templates, OpenCode matching, verification, backups, secrets, security invariants,
  and `operations.py` operation modes/typed execution options.
- `src/sandboxspec/services/ports.py` — `Protocol` ports and clock alias in domain language.
- `src/sandboxspec/services/` — use cases: project context/commissioning/scaffold/plan/provision/
  reconcile/verify/connect/backup/restore/remove, policy reconciliation, host baseline,
  capability discovery, user config, guest bootstrap and receipts.
- `src/sandboxspec/adapters/` — port implementations: `native_runner`, `sbx_environment`,
  `sbx_settings`, `sbx_policy`, `sbx_secrets`, `sbx_guest`, `catalog_repository`, `config_files`,
  `state_store`, `archive_store`, `opencode_store`, `workspace_files`, `capability_probe`,
  `disk_space` and `ssh_config`.
- `src/sandboxspec/entrypoints/cli.py` — CLI entry point, dispatch, settings scope and error mapping.
- `src/sandboxspec/entrypoints/commands/` — thin CLI command modules (`config`, `init`, `plan`,
  `apply`, `provision`, `reconcile`, `verify`, `connect`, `backup`, `restore`, `remove`, `discover`,
  `host`) and confirmation.
- `src/sandboxspec/entrypoints/presentation.py` — plan/report rendering and redacted display.
- `src/sandboxspec/entrypoints/tui.py` — interactive terminal pickers for CLI selections.
- `src/sandboxspec/data/` — packaged catalog and legacy example projects.

Minimal CLI-contract compatibility facades (`app.py`, `cli.py`, `scaffold.py`,
`errors.py`, `runner.py`, `commands/*`) exist only for `tests/contracts`
imports. Target code must not import them; import the target modules directly.

Do not reintroduce private cross-command imports such as `provision._helper`; move
shared behavior into `src/sandboxspec/services/` or `bootstrap.py`.
