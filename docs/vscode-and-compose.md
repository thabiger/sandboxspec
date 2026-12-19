# VS Code, applications, Git and files

## Remote SSH

Install the extension once on the Mac if needed:

```bash
code --install-extension ms-vscode-remote.remote-ssh
```

Connect to the canonical workspace after commissioning:

```bash
code --remote ssh-remote+demo-api.sbx /home/agent/workspace/demo-api
ssh -o ForwardAgent=no demo-api.sbx
```

Do not open a local folder as a fallback. OpenCode and VS Code must see the same
guest files, run as the guest `agent` user and debug inside the VM. Keep
Workspace Trust enabled; do not auto-trust agent-generated workspace files.
Review `.vscode/settings.json`, tasks and debug configurations before use.
Language/debugging extensions should be installed on the remote side where
supported; minimize local extensions that hold host credentials.

## Private Docker and Compose

Docker and Compose remain native guest commands:

```bash
docker compose up -d
docker compose ps
docker compose logs -f
docker compose down
```

The host Docker socket is never mounted. The guest uses its private daemon.

## Application ports

Declare creation-time ports in the native environment file:

```yaml
ports:
  - sandbox: 8080
    host: 8080
    hostIP: 127.0.0.1
    protocol: tcp4
```

For on-demand native mapping:

```bash
sbx port publish demo-api 127.0.0.1:8080:8080
sbx port ls demo-api
sbx port unpublish demo-api 8080
```

Port publication may start a stopped VM; verify the latest security state first.
Loopback publication is the enforced default; in an explicit `security.mode: warn`
project contract non-loopback publication is allowed only with a reviewed risk
warning. Do not use `0.0.0.0`, broad protocols or automatic publication of
guest-discovered services unless that risk is deliberately accepted. Databases
and internal APIs stay private unless a specific reviewed tunnel is required.

## Git

Use native Git inside the guest. The composition supports `init`, `clone` and
`empty`. Clone URLs must be HTTPS without embedded credentials; start with a
repository-scoped read identity. Write access is optional and requires protected
branches and limited CI credentials. Never auto-push, merge or deploy.

## Files

Use native `sbx cp` explicitly:

```bash
sbx cp ./requirements.txt demo-api:/home/agent/workspace/demo-api/
sbx cp demo-api:/home/agent/workspace/demo-api/report.pdf /path/to/private-staging/report.pdf
```

Do not copy host home directories, management files, credential directories or
arbitrary symlinks. Treat guest exports as untrusted and staging directories as
private. Composite backup/restore validates archives independently on the host.
