# Testing

## Offline suite

```bash
make test
make lint
```

`make lint` includes Ruff's pydocstyle rules for `lib/` and `scripts/`; tests are
exempt. The documentation policy is in `AGENTS.md`.

The offline suite uses fake `sbx`/guest responses and isolated temporary state. It
never touches host Docker, the real daemon, keychain, personal config or the
network. It asserts exact argv arrays, plans, security blocks, stale-plan
rejection, archive traversal, duplicate keys, env overrides, policy ownership and
drift.

Coverage categories:

- `tests/unit/`: config, runner, settings, policy, environment, security,
  OpenCode, guest and recovery.
- `tests/integration/test_extensibility.py`: E01–E18 data-only extensibility and guardrail modes.
- `tests/live/`: opt-in operator-run harness (not run by `make test`).

## Configuration extensibility gate (E01–E18)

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

## Live Mac acceptance (A01–A21)

The live harness is separate and opt-in. It must use a unique disposable
`ai-workspace-smoke-*` namespace, synthetic credentials and controlled endpoints.
It must never mutate `example-sandbox` or real secrets. Record redacted observations,
versions, timestamps, expected/actual, exit status and `PASS`/`FAIL`/`SKIP`/`NOT RUN`.

Current status: **NOT RUN**. The read-only M0 inspection is complete and the
native environment plan for `demo-api` succeeds without creating a VM. A mandatory
skipped live test blocks a fully verified release claim.

## Manual steps that cannot be replaced by automation

- `sbx login` and macOS-native installation/update.
- OpenCode Desktop GUI SSH registration and pairing.
- VS Code first remote connection, extension download and debugger breakpoint.
- Real local-inference `/v1/models` confirmation and model choice.
- Hosted Go provider/auth/endpoint verification with explicit consent.
- Real backup restoration into a fresh VM and application tests.
- Removal confirmation for disposable test environments.

## Evidence locations

Runtime evidence lives outside Git in `~/ai-workspace-state/evidence/`,
`~/ai-workspace-state/receipts/`, `~/ai-workspace-state/backups/` and the bounded
journal. Never store credentials, pairing links or service passwords there.
