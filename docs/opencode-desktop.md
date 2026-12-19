# OpenCode Desktop

## Verified local capabilities

- Host CLI: `opencode v2.5.1`
- Desktop: 2.5.1
- Guest reference kit: `opencode v2.5.0`
- V2 commands observed: `service`, `pair`, `session export/import`, `serve`,
  `api`, `auth`, `models`, `debug`.
- The protected reference guest has a managed service on
  `http://127.0.0.1:49374` and proxy-mediated provider placeholders.

The guest binary is authoritative inside the VM. Do not copy host OpenCode data,
auth state, service passwords or logs into a project.

The sbx OpenCode kit may inject a remote `mcp-gateway` entry into the global
guest config. Deployment preserves unknown native keys and verifies the reviewed
managed subset rather than byte-equality. This gateway is a Docker-provided
remote integration, not a host MCP command; review or disable it explicitly in
native JSON if it is not desired. The automation does not add it. Explicit
native kits in `sbxenv.yaml` are passed through and shown in the reviewed plan;
post-create native `mcp_servers` registrations remain mode-checked (`enforced`
blocks, `warn` reports a warning).


## Native Desktop SSH (preferred)

Use the native Desktop remote SSH UI and select the canonical guest workspace:

```text
ssh host: demo-api.sbx
workspace: /home/agent/workspace/demo-api
```

Verify with:

```bash
ssh -G demo-api.sbx | grep -E '^(hostname|user|proxycommand|stricthostkeychecking) '
ssh -o ForwardAgent=no demo-api.sbx
```

Strict host-key checking must remain enabled. First use may require explicit
trust-on-first-use. The agent user is `agent` and its home is `/home/agent`.
`make connect PROJECT=demo-api` prints the same path and checks the resolved SSH
configuration; it does not start a service or tunnel for this strategy.

## Managed service fallback

If Desktop SSH does not meet the lifecycle/persistence requirement, configure one
guest service:

```bash
opencode service set hostname 127.0.0.1
opencode service set port 49374
opencode service set remote false
opencode service start
opencode service status
```

From the Mac, use native SSH local forwarding:

```bash
ssh -N \
  -o ForwardAgent=no \
  -o ExitOnForwardFailure=yes \
  -L 127.0.0.1:49375:127.0.0.1:49374 \
  demo-api.sbx
```

Then pair locally from inside the guest with the host-facing loopback URL
(`opencode pair --url http://127.0.0.1:49375`). Pairing output is a temporary
credential: show it only in the interactive terminal, never in logs, receipts,
screenshots or automation. Never use `opencode pair --remote`.

`make connect PROJECT=demo-api --managed-service` prints this plan. It does not
start an unrequested background tunnel. Do not implement a second server; the
Desktop app, TUI and web UI must attach to the same selected server.

## Lifecycle behavior

Closing Desktop does not stop the VM. A stopped VM preserves files and saved
state but interrupts processes; an in-flight agent task is not guaranteed to
resume. `make verify` is read-only while stopped; rerun the guest checks after a
safe start. The managed service must remain alive while the VM runs if that
strategy is selected.

## Sessions

Use native session commands; do not build a session database:

```bash
opencode session list --format json
opencode session export SESSION_ID
opencode session import SESSION_FILE
```

Verify version compatibility and canonical workspace paths during live
commissioning. Sanitized exports are for sharing; restore may require private,
unsanitized exports.
