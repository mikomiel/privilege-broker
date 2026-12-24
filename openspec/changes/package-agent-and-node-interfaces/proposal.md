## Why

A release publishes only the approval service image. A deployer who wants the target dispatcher or an agent interface must write the forced-command wrapper, the sshd and sudo rules and an MCP server. These parts are trust boundaries, and a small mistake in one of them can remove a control.

## What Changes

- **BREAKING**: the base installation contains the bridge, the client, the worker and the dispatcher, and needs only `cryptography`. The approval service needs the new `server` extra. The container image installs that extra, so image users see no change.
- Add the `privilege-broker-dispatcher` command, reviewed sample files for the node, and a node install guide.
- Add the `privilege-broker-bridge` command to the base installation. It answers one JSON frame for each call and then ends.
- Add `privilege-broker-mcp`, a small stdio MCP server in Go. It offers `pve_mutation_request` and `pve_mutation_status`, and it gets each answer from one configured command: the bridge command on the same host, or the same command over SSH.

## Capabilities

### New Capabilities

- `node-installation`: the installable target dispatcher and the host configuration that restricts it.
- `agent-mcp-server`: the MCP interface to the approval bridge, and the command contract between them.

### Modified Capabilities

None. The PVE wire formats, the signature, expiry and replay checks, the policy schema and the certificate restrictions do not change.

## Impact

The change touches package metadata, the container build, new command modules, examples and documentation. It adds Go as a second language, with its own checks and release files. Deployers own accounts, keys, tokens, target policy and network placement.

Not in scope: a package index, an Ansible role, an execution-outcome API, an MCP network listener, a request key for idempotent creation and any deployment.

Issues: [#101](https://github.com/mikomiel/privilege-broker/issues/101), [#102](https://github.com/mikomiel/privilege-broker/issues/102)
