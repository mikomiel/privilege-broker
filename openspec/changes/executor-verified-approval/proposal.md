## Why

The dispatcher on a PVE node trusts only the lease that the broker signs. A broker that an attacker controls can thus authorize an operation that no person approved. [Issue #141](https://github.com/mikomiel/privilege-broker/issues/141) asks that an executor checks the passkey approval itself.

This change contains documents only. It authorizes no code, release or deployment. It is strictly an optional, opt-in enhancement (never required for ordinary operation) and is parked until Wave 1 non-SSH pull execution is verified in runtime.

## What Changes

- With a new broker setting, the person approves PVE operations on a small static approval page with its own origin, which the broker cannot change. The page builds the challenge from the values that it shows. Sign-in passkeys then no longer approve them.
- The broker sends the assertion with the lease.
- The node verifies it with its own approver key file. One approval then runs at most once on a node.
- The page makes each approver key. The operator proves it with the security key.

**The gain:** under the conditions of the design, the broker with its keys cannot authorize an operation on a node with the check on. A touch at broker sign-in is worthless to a node.

**The limit:** the person must read the page. If one party controls broker and page, the node cannot detect it.

## Capabilities

### New Capabilities

- `executor-approval`: approval page, approver keys, approval proof, checks of the node and single use.

### Modified Capabilities

- `operation-authorization`: with the approver key setting, an approver key, not a sign-in passkey, approves a PVE request.

## Non-Goals

- Proof that the person read the page.
- A node name or deployment identifier in the signed request of version 1.
- The page for sign-in or UniFi approvals.
- Other consumers (tasks 5).
- Synced passkeys as approver keys, and remote distribution of approver keys.
- Protection against root or the dispatcher account on the node, or a compromised device of the person.

## Impact

- Later: static page files, a small verifier in the base package, one broker setting, a claim store column, one dispatcher option and one unsigned lease member. No new Python dependency, broker schema step, or worker or bridge change.
- Deployers own the page hosting, key files, security keys, unique container numbers and the SSH setup of each node.
