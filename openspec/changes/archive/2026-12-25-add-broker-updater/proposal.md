## Why

An update of the approval service is manual work with administrative access to the broker host: check the attestation, stop the service, copy the database, change the image, and look if it works. A person who does this alone can forget the attestation or the backup. A failed update then needs the most care at the worst time.

## What Changes

- Add a host program, `privilege-broker-updater`. A timer on the broker host starts it. It has no port, no forge account and no GitHub account.
- `check` reads the approved version and digest from a file on the host, compares the version with the running one, verifies the attestation and reports. It changes nothing.
- `apply` does the same and then exchanges the image: backup, trial while the service refuses all work, then acceptance or a return to the earlier image and database. A stop at any point is safe, and the next run completes or reverses the update.
- Add a command in the image, `privilege-broker-state`, with `in-progress`, `backup` and `ready`. The updater thus knows no table of the database.
- Add a closed state of the service: while a file with the name `closed` or `closed-by-updater` is next to the database, each call except `/ready` and `/metrics` gets 503. `/health` gets 503 too.

The source of the consent is one replaceable part. Now it is the file. Later it is a passkey approval that the updater verifies itself ([issue #141](https://github.com/mikomiel/privilege-broker/issues/141), [issue #142](https://github.com/mikomiel/privilege-broker/issues/142)). The other parts stay.

## Capabilities

### New Capabilities

- `broker-update`: the consent, the attestation, the exchange, the return, and the closed state of the service.

### Modified Capabilities

None. Approvals, wire formats, signatures and deadlines do not change.

## Impact

The change adds one host command, one command in the image, one layer in the application, sample systemd units and documentation. It adds no Python dependency. The host needs Podman, systemd and a pinned `cosign` binary. `apply` also needs the monitoring token of the service, because the trial uses `/ready`.

To use `apply`, a deployer changes the service definition once, so that it runs a local image tag. `check` needs no such change.

Deployers own the file with the approved version and the way it gets to the host, the alert for a failed unit, the installation of the updater and of `cosign`, and the backups for a lost host.

Not in scope:

- an update of the updater, of `cosign`, or of a worker, dispatcher or MCP server
- the passkey approval, its document and its page
- Docker, Kubernetes, rootless Podman, or more than one broker host
- an automatic return after the new version was accepted, or an update to an older version
- signing keys, TLS files, the policy, or any deployment.

Issue: [#142](https://github.com/mikomiel/privilege-broker/issues/142)
