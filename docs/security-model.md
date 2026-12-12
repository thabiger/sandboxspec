# Security model

## Mandatory invariants

| ID | Invariant | Enforcement / check |
|---|---|---|
| S01 | Local execution only; no cloud fallback | runner rejects `--cloud` and cloud environment selections |
| S02 | Mountless creation; no host workspace/extra/kit mounts | native env validation + `sbx inspect` host/runtime mount checks |
| S03 | No host Docker socket, agent forwarding, shared skills, browser/clipboard/GPU/USB/display, host MCP | mandatory settings + sandbox options + inspection |
| S04 | Deny-by-default egress with reviewed exceptions | native `default-deny-all` check, composed profiles, effective `policy check` |
| S05 | No host control-plane or cross-project access; loopback listeners only | ports host-IP validation, inspection, no host mounts |
| S06 | No raw credentials in config, argv, plans, logs, backups or state | secret-shape redaction, native proxy placeholders, forbidden `auth export` |
| S07 | Trusted argv, no shell/eval/guest-supplied host commands | `lib/runner.py`, native env validator, no lifecycle/command secrets |
| S08 | Unknown effective security state blocks activation | missing metadata/assertions/policy become explicit failures |
| S09 | Removal requires confirmation and backup safety | `make remove` gate; no bulk deletion or `--force` default |
| S10 | Source/session recovery independent of VM | manifest backup + safe restore workflow |
| S11 | Hosted inference requires explicit consent and scoped credentials | `inference.mode`, hosted-data flag, denies, secret catalog |
| S12 | One server strategy/identity/workspace per project | project composition + identity receipt + connect workflow |

## What is checked, not assumed

- Mandatory effective settings are compared to an independent baseline, not to the
  configuration being applied. `feature.ssh` is verified as a JSON object with
  `enabled: true`.
- Sandbox inspection must report no workspace, no host mounts, no runtime mounts,
  `agent: opencode`, and only loopback port publications.
- Effective network decisions are checked with the native read-only
  `sbx policy check` evaluator; desired allow/deny rules must match.
- Guest OpenCode configuration is read back and compared with the reviewed
  composition. Agent-editable drift is reported.
- Local-only projects must explicitly deny hosted inference endpoints, including
  routes a kit may grant. A deny in the project scope takes precedence; this is
  checked live rather than assumed.
- Global `opencode.ai` credentials are reported. A local-only project must not
  have a usable hosted route; the global secret should be rescoped or removed
  with impact review because the protected reference sandbox may use it.

## Residual risks and operator responsibility

Docker Sandboxes is the runtime enforcement boundary. `make`/Python are not a
firewall or hypervisor. Hostname filtering has documented shared-IP and
connection-attribution limits; allowlisting is not DLP. A direct native operation
by the trusted operator can bypass managed checks, including `sbx rm`,
`sbx policy allow`, `sbx settings set` and SSH. Re-run `make verify` after direct
changes and before treating a project as managed.

A malicious guest can generate misleading source metadata or archives. Hashes
prove integrity of captured bytes, not their trustworthiness. Never execute
guest artifacts on the host; use the reviewed restore path and fresh VM.

No background monitor exists in v1. Drift is detected when you run plan/verify,
not continuously.
