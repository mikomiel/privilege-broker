## Why

The broker checks the passkey and signs a short authorization. The executor trusts that signature. A compromised broker with its signing key can thus make an authorization that no person approved. [Issue #141](https://github.com/mikomiel/privilege-broker/issues/141) asks that an executor of a high-impact operation checks the passkey approval itself.

This change contains documents only. It authorizes no code, release or deployment.

## What Changes

- Define an approval document (`executor-approval-v1`) that the executor makes with its own nonce, and a challenge over its exact bytes, separate from the present challenges.
- Let each executor keep its own file of pinned passkeys. Only a person on that host changes it. The operator takes the first public key from the authenticator, not from the broker.
- Let the executor verify the assertion with `cryptography` only and apply its own local limit.
- Keep a durable ledger on the executor. A lost reply is recoverable after the expiry, a live operation differs from a dead one, and an unknown outcome blocks its target until a person clears it on that host.
- Limit version 1 to the broker update. An operation that needs an independent preview stays blocked until a later change adds one.
- Start with an offline prototype with synthetic keys, before any product code.

## Capabilities

### New Capabilities

- `executor-approval`: pinned passkeys, the approval document, the checks of the executor, single use and recovery.

### Modified Capabilities

None. The broker only shows the document and carries the assertion. It makes no decision with it and gives the pinned key no authority. So the present ceremony, `operation-authorization` and `admin-identity` stay as they are. A later consumer that also needs a broker grant has a second signature.

## Non-Goals

- A change to the PVE lease and certificate formats (`pve-operate-v1`, `pve-approval-v1`, `pve-execution-v1`) or to the signed fields of `pve-grant-v1`.
- One signature for both a broker approval and an executor. It needs a change of `operation-authorization` and `admin-identity`.
- An independent preview or a local signing command.
- Synced or phone passkeys as pinned keys in the first version.
- Remote distribution of pinned keys or of revocations.
- The design of the consumer operations: [#142](https://github.com/mikomiel/privilege-broker/issues/142), [#143](https://github.com/mikomiel/privilege-broker/issues/143), [#144](https://github.com/mikomiel/privilege-broker/issues/144) and [#404](https://github.com/mikomiel/privilege-broker/issues/404) keep their own designs.
- Protection against root on the executor host.
- Exactly-once external effects.

## Impact

- This change: files under `openspec/changes/executor-verified-approval/` only.
- Later: a base-package verifier, a ledger, one local command, and in the broker a way to show the document and carry the assertion. The base package gets no new Python dependency. The updater host needs a second environment with `cryptography` for the verifier.
- Operators need a FIDO2 security key and the `libfido2` tools to create a key.
- Deployers own the pin files, the ledgers, a new ledger after a restore, and the security keys.
