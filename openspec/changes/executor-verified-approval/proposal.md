## Why

The dispatcher on a PVE node trusts only the lease that the broker signs. A broker that an attacker controls can thus sign a lease for an operation that no person approved. [Issue #141](https://github.com/mikomiel/privilege-broker/issues/141) asks that an executor checks the passkey approval itself.

This change contains documents only. It authorizes no code, release or deployment.

## What Changes

- PVE nodes are the first consumer, for the six `ct.*` actions of the SSH dispatcher.
- The broker keeps the assertion that the person already gives and sends it with the lease. The ceremony, the challenge and the number of touches do not change.
- The node calculates the challenge again and verifies the assertion with a key from its own approver key file. Only a person with root on the node changes this file.
- The node claims the approved request in addition to the lease. One approval then runs at most once on a node, also with many leases.
- The operator reads the first public key from the security key, or proves a candidate key with it. The broker is not trusted for this key.
- An offline prototype and a hardware check come before any product code.

**The gain:** under the node conditions of the design, the broker or its lease key alone can no longer authorize an operation on a node with the check on.

**The limit:** a compromised broker can still show a false text and get a signature for another operation inside the node policy. It can also keep that approval and use it once later.

The broker update ([#142](https://github.com/mikomiel/privilege-broker/issues/142)) is no longer the first consumer. Its consent file is writable only by root on the host, and the broker cannot reach it. An approval on a page of the broker would make that consent weaker against a compromised broker.

## Capabilities

### New Capabilities

- `executor-approval`: approver key file, approval proof, checks of the node and single use.

### Modified Capabilities

None. The new requirements add to `operation-authorization` and `pve-execution`. No present requirement changes.

## Non-Goals

- Proof that the person saw the correct text, or that the consent is recent.
- A node name in the signed request, before a new version of that request.
- Operations through the pull executor, before its signed request covers the proposal.
- High-impact node operations ([#404](https://github.com/mikomiel/privilege-broker/issues/404)) and policy changes ([#143](https://github.com/mikomiel/privilege-broker/issues/143)). They need a preview that does not come from the broker.
- Ansible operations ([#144](https://github.com/mikomiel/privilege-broker/issues/144)). They need their own signed request.
- Synced passkeys as approver keys, and remote distribution of approver keys.
- Protection against root or the dispatcher account on the node.

## Impact

- This change: files under `openspec/changes/executor-verified-approval/` only.
- Later: a small verifier in the base package, a claim store column, one dispatcher option and one unsigned member in the lease reply. No new Python dependency, no broker schema step and no worker or bridge change.
- Deployers own the approver key files, the security keys, unique container numbers and the SSH setup of each node.
