# Backup and recovery

## Why a composite workflow

A persistent VM is not a backup. A Git bundle covers committed history, not dirty
or untracked files or agent conversations. `make backup` spans source, Git state,
native OpenCode session exports, trusted config hashes and an optional declared
database dump.

## Backup contract

```bash
make backup PROJECT=demo-api
```

The backup is a consistent/quiesced project snapshot by default. Stop active
agent tasks and writers with approval; export sessions while the native service
is available. A source-only mode would be weaker and is not sufficient for safe
removal when sessions are required.

The host-generated manifest includes:

- backup ID, project and native sandbox ID;
- canonical guest workspace and UTC timestamp;
- tool versions and trusted configuration hashes;
- Git branch, HEAD and dirty indicator when available;
- categories included/excluded and archive SHA-256;
- exported session IDs/count;
- completeness and restore-test status.

Archives are validated on the host: no absent/duplicate paths, no absolute paths
or `..`, no escaping symlink/hardlink targets, no special files, and a bounded
uncompressed size. Credentials/caches are excluded by reviewed patterns
(`.env`, venvs, node modules, SSH/cloud config, package credentials). This is not
a general secret scanner and not a lossless archive. Treat every backup as
confidential; use encrypted host storage for sensitive projects.

`service.json`, OpenCode auth data, `opencode.db` and pairing links are never
included. Re-provision credentials from the trusted native store after restore.

## Host-mounted projects

A project with `workspace.mount: host` has host-owned source. Its backup skips
source and Git state entirely: no guest tar, no source `sbx cp`, and no archive
file are created. The manifest records `workspace_backup: host-skipped`,
`archive: null`, `git: null` and only the `sessions` and `configuration`
categories. `validate_backup` accepts that shape only for host-skipped manifests;
mountless backups still require a present archive with a matching SHA-256. Host
source recovery is the host backup/VCS of the project root.

## Restore to a new environment

```bash
# create projects/demo-api-recovered.yaml and its native layers first
make restore BACKUP=demo-api-20261212T... PROJECT=demo-api-recovered
make verify PROJECT=demo-api-recovered
```

Restore in v1 targets only a new name. It validates the manifest and archive,
creates a fresh mountless VM, re-applies current trusted policy and configuration,
extracts only inside the verified guest workspace, imports approved sessions, and
requires application tests and hashes to pass. It does not execute archived code
on the host and does not blindly reuse old policy. Restore refuses host-skipped
backups (there is no source archive) and refuses host-mounted targets at plan
time before creating anything, since extracting an archive there would write into
the host project directory.

A checksum proves integrity, not correctness or trust. A restore is marked
`restored-unverified` until tests and GUI/application checks pass.

## Removal

```bash
make backup PROJECT=demo-api
make remove PROJECT=demo-api
```

Removal checks the exact native identity, ownership receipt, latest complete
backup and restore-test status. It requires typed confirmation of
`project:sandbox-id`, then runs native `sbx stop` and `sbx env rm` with the
original explicit files. It never uses `--force` automatically and does not prune
global credential bindings. For host-mounted projects the plan states that the
host project directory is not modified or deleted. Direct native `sbx rm`/`sbx
env rm` bypasses this gate and is documented as such.

## Migration

Creation-only changes (workspace mount contract, kits, ports, secrets, bindings,
sandbox options) are not applied by deleting and recreating a VM. The supported
path is: backup, provision/restore a fresh environment with the new
configuration, validate it, then remove the old one with explicit approval.
`make apply` reports `recreation-required` instead of automating destructive
replacement. Backup, restore, connect and remove honor the reviewed workspace
contract and project guardrail mode: default `enforced` fails on host-exposing
inspection findings except the exact project-root host workspace contract, while
`warn` reports other findings as warnings. Host-mounted projects have no source
archive and restore is mountless-only.
