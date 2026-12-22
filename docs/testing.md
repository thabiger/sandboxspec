# Testing

## Quality gates

Run every quality gate with one command from any working directory:

```bash
./check.sh
make check
```

The script resolves the repository root, uses the local `.venv` tools installed
by `./install.sh`, and runs each gate separately, reporting `PASS`/`FAIL` and
exiting non-zero if any gate fails:

- `ruff format --check .`
- `ruff check .`
- `ty check src`
- `lint-imports`
- `complexipy`
- `.venv/bin/python -m pytest -q`

`./check.sh --fix` applies `ruff check --fix .` (safe fixes only) and
`ruff format .` before running the same gates. It never bypasses or weakens a
gate.

All gates block directly from a clean checkout: no report-only mode and no
import-linter `ignore_imports` entries. `complexipy` enforces the configured
maximum cognitive complexity of 10 for `src`, and `lint-imports` enforces all
four target layer contracts. Only permanent exceptions remain in `pyproject.toml`:

- tests policy: `tests/**` ignores `S101`, `PLR2004`, `ANN`, `ARG` and `D`
  (tests are exempt from pydocstyle);
- CLI entry points: `src/sandboxspec/entrypoints/**` allows `T201` for stdout
  results, and `**/entrypoints/cli*` allows `FBT001`/`FBT002` for argparse
  boolean flags;
- CLI contract tests: `tests/contracts/cli_harness.py` and
  `tests/contracts/test_cli_contract.py` remain excluded from formatting and
  keep their existing lint exceptions.

Narrow inline `# noqa: CODE  reason` comments cover validated argv execution,
CLI/TUI forwarding helpers and test fake native dispatchers or end-to-end
contract assertions; blanket file ignores are not used. New formatting, lint,
type, architecture or complexity regressions fail directly.

The `make test` and `make lint` targets run only the test suite and Ruff lint
across the repository; individual gates can also be run with `.venv/bin/...`.
`make lint` includes Ruff's pydocstyle rules for `src/sandboxspec/`; tests are
exempt. The documentation policy is in `AGENTS.md`.

## Offline suite

The offline suite uses fake `sbx`/guest responses and isolated temporary state. It
never touches host Docker, the real daemon, keychain, personal config or the
network. It asserts exact argv arrays, plans, security blocks, stale-plan
rejection, archive traversal, duplicate keys, env overrides, policy ownership and
drift.

Layout and coverage categories:

- `tests/contracts/`: CLI contract tests
  (`test_cli_contract.py`, 68 tests) with deterministic fake native tools from
  `cli_harness.py`; excluded from Ruff formatting.
- `tests/unit/`: domain rules and models (plan, variables, guardrails, catalog,
  network policy/security, settings, environment, OpenCode, templates/guest,
  backup, verification, URL parsing, operation modes and docstring/import
  guards); services over fake ports (host baseline, project context and
  commissioning, provision/reconcile, verify, connect, backup/restore/remove,
  policy reconciliation, discovery/user config, scaffold, guest bootstrap,
  receipts, clock/timeouts); adapters and storage (native runner, state store,
  catalog/config repository, sbx gateways, OpenCode/workspace/archive adapters,
  packaging); and entrypoints/presentation (thin commands, CLI composition, host
  presentation, TUI, logging, errors and runtime safety).
- `tests/integration/`: `test_cli_fake.py` end-to-end CLI flows through fake
  native tools and `test_extensibility.py` for E01–E19 data-only extensibility
  and guardrail modes.
- `tests/live/`: opt-in operator-run harness; not run by `./check.sh`,
  `make test` or `make check`.

## Extensibility coverage (E01–E19)

| ID | Offline evidence |
|---|---|
| E01 | A setting present in vendor metadata and platform YAML yields the exact native set argv without a new mapping |
| E02 | bool/int/float/string/JSON values serialize to one literal argv element |
| E03 | explicit unset yields `sbx settings unset KEY` |
| E04 | a new equality assertion is evaluated from native metadata |
| E05 | an environment-variable override is reported and blocks activation |
| E06 | a new safe native `sandboxOptions` property is passed through to `sbx env plan` |
| E07 | explicit native layers are ordered and planned without `--force` |
| E08 | an unknown native OpenCode property survives composition |
| E09 | new template packages/checks work without Python changes |
| E10 | a new template via `extends` works; cycles fail safely |
| E11 | a new exact profile destination is composed |
| E12 | a new project reusing existing layers loads without code changes |
| E13 | a vault `ref` secret layer validates without fetching a secret |
| E14 | enforced mode blocks lifecycle/host hooks/mounts/passthrough |
| E15 | native failure is reported with vendor stderr and no cloud fallback |
| E16 | a manual native rule is reported as unmanaged drift, not adopted/deleted |
| E17 | native kit declarations pass through without custom source restrictions and are visible in plan/receipt/verify |
| E18 | explicit `security.mode: warn` accepts host-exposing fields with warnings |
| E19 | project-owned `workspace.mount: host` contract is accepted under `enforced` with exact native workspace resolution |

Additional offline coverage includes guardrail mode validation/enforcement,
warning redaction, plan/receipt/verify visibility for kits and warnings, warn-mode
inspection findings reported as warnings, host workspace contract validation and
exact-match inspection failures, host provisioning skipping guest workspace
initialisation, host backup source skipping and archive-less manifest validation,
restore refusal for host-skipped backups and host targets, full inherited/kit
policy-rule listing, and native approval argv without forced host-command
skipping.

## Live Mac acceptance

The live harness is separate and opt-in. It must use a unique disposable
`sandboxspec-smoke-*` namespace, synthetic credentials and controlled endpoints.
It must never mutate sandboxes outside that namespace or real secrets. Record
redacted observations, versions, timestamps, expected/actual, exit status and
`PASS`/`FAIL`/`SKIP`/`NOT RUN`.

No live acceptance run is recorded in the repository. A mandatory skipped live
test blocks a fully verified release claim.

## Manual steps that cannot be replaced by automation

- `sbx login` and macOS-native installation/update.
- OpenCode Desktop GUI SSH registration and pairing.
- VS Code first remote connection, extension download and debugger breakpoint.
- Real local-inference `/v1/models` confirmation and model choice.
- Hosted Go provider/auth/endpoint verification with explicit consent.
- Real backup restoration into a fresh VM and application tests.
- Removal confirmation for disposable test environments.

## Evidence locations

Runtime evidence lives outside Git in `~/.local/state/sandboxspec/evidence/`,
`~/.local/state/sandboxspec/receipts/`, `~/.local/state/sandboxspec/backups/`
and the bounded journal (override with `SANDBOXSPEC_STATE`). Never store
credentials, pairing links or service passwords there.
