# Security model

## Guardrail modes

Every project has a reviewed `security.mode` (default `enforced` from
`projects/<name>.yaml`):

- **`enforced` (default):** blocks host-exposing/risky native environment
  features and fails verification when inspection finds them. This is the
  historical contract documented below.
- **`warn` (explicit opt-in):** allows those native vendor features but shows
  structured warnings (`code`, field, consequence) in the reviewed plan before
  confirmation, records warning codes in the receipt, and reports them as
  `WARNING` rather than `FAIL` in `make verify`. Warnings are covered by the
  project file/plan hash; no project is widened silently.

In both modes, cloud execution, shell/argv safety, repository path safety,
project/sandbox identity, explicit confirmation, secret redaction, host baseline
assertions, and effective project network/local-only policy remain hard.

## Mandatory invariants (enforced default mode)

| ID | Invariant | Enforcement / check |
|---|---|---|
| S01 | Local execution only; no cloud fallback | runner rejects `--cloud` and cloud environment selections (both modes) |
| S02 | Mountless creation; no host workspace/extra/kit mounts | native env validation + `sbx inspect` host/runtime mount checks; warning in warn mode |
| S03 | No host Docker socket, agent forwarding, shared skills, browser/clipboard/GPU/USB/display, host MCP | mandatory settings, sandbox options and inspection; host-exposing options warn in warn mode |
| S04 | Deny-by-default egress with reviewed exceptions | native `default-deny-all` check, composed profiles, effective `policy check` (both modes) |
| S05 | No host control-plane or cross-project access; loopback listeners only | ports host-IP validation, inspection; non-loopback publication warns in warn mode |
| S06 | No raw credentials in config, argv, plans, logs, backups or state | secret-shape redaction; raw credential warnings never echo values; literal/command secret sources blocked in enforced and warned in warn mode |
| S07 | Trusted argv, no shell/eval/guest-supplied host commands | `lib/runner.py`; lifecycle/host-command features blocked in enforced and warned in warn mode |
| S08 | Unknown effective security state blocks activation | missing metadata/assertions/policy become explicit failures; unparseable inspection records remain hard in both modes |
| S09 | Removal requires confirmation and backup safety | `make remove` gate; no bulk deletion or `--force` default |
| S10 | Source/session recovery independent of VM | manifest backup + safe restore workflow |
| S11 | Hosted inference requires explicit consent and scoped credentials | `inference.mode`, hosted-data flag, denies, secret catalog; still hard in both modes |
| S12 | One server strategy/identity/workspace per project | project composition + identity receipt + connect workflow |

## What is checked, not assumed

- Mandatory effective settings are compared to an independent baseline, not to the
  configuration being applied. `feature.ssh` is verified as a JSON object with
  `enabled: true`.
- Sandbox inspection must report no workspace, no host mounts, no runtime mounts,
  `agent: opencode`, and only loopback port publications in enforced mode; in
  warn mode the same findings are reported as warnings.
- Effective network decisions are checked with the native read-only
  `sbx policy check` evaluator; desired allow/deny rules must match.
- Guest OpenCode configuration is read back and compared with the reviewed
  composition. Agent-editable drift is reported.
- Local-only projects must explicitly deny hosted inference endpoints, including
  routes a kit may grant. A deny in the project scope takes precedence; this is
  checked live rather than assumed.
- Declared native kits are passed through without custom source restrictions,
  shown in the plan, recorded in the receipt, and reported by verification.
  Inherited/kit network rules are listed in full and never claimed as owned.
- Global `opencode.ai` credentials are reported. A local-only project must not
  have a usable hosted route; the global secret should be rescoped or removed
  with impact review because the protected reference sandbox may use it.

## Residual risks and operator responsibility

Docker Sandboxes is the runtime enforcement boundary. `make`/Python are not a
firewall or hypervisor. Hostname filtering has documented shared-IP and
connection-attribution limits; allowlisting is not DLP. In `warn` mode, host
mounts, host lifecycle commands, passthrough devices, broad port publication and
literal/command credentials are operator-accepted risks — warnings are advisory
and do not remediate the exposure. A direct native operation by the trusted
operator can bypass managed checks, including `sbx rm`,
`sbx policy allow`, `sbx settings set` and SSH. Re-run `make verify` after direct
changes and before treating a project as managed.

A malicious guest can generate misleading source metadata or archives. Hashes
prove integrity of captured bytes, not their trustworthiness. Never execute
guest artifacts on the host; use the reviewed restore path and fresh VM.

No background monitor exists in v1. Drift is detected when you run plan/verify,
not continuously.
