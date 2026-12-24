## Why

The broker can enrol one passkey, once. A lost authenticator locks the operator out, a passkey cannot be revoked, and a second person cannot approve. The passkey is the root of every approval, so its lifecycle needs the same care as an approval.

## What Changes

- Add several equal admins. Each admin has one or more named passkeys. Every admin can approve every request.
- Add a Security page to the operator console: add, rename and revoke passkeys; invite and remove admins; change one's own display name; list and revoke sessions.
- Require a fresh passkey assertion, bound to the exact change, for every change. A session cookie alone changes nothing.
- Activate an invited admin only after an existing admin confirms the exact new passkey.
- Add recovery that starts and finishes on the broker host. No network route can start it.
- Audit every change with its evidence and notify the operators.
- Require browser hardening on every operator page before the feature can be enabled.
- Show the algorithm of each passkey and set the offered algorithms explicitly: ML-DSA first, then ES384. P-256 and EdDSA need an opt-in for added and invited passkeys.

## Capabilities

### New Capabilities

- `admin-identity`: equal admins, named passkeys, invitations, sessions, host-only recovery and the authorization of each identity change.

### Modified Capabilities

- `operation-authorization`: approval authority comes only from an active passkey of an active admin.
- `operator-notifications`: the broker sends a notice for each identity change.

## Non-goals

- Roles, a four-eyes rule, groups or per-provider approval rights.
- Email, SMS, password or recovery-code login. External identity providers.
- Attestation policy or a list of permitted authenticator models.
- A change to PVE or UniFi wire formats, leases, certificates or agent identity.
- The signature algorithm of leases and SSH certificates. This needs its own decision.
- Recall of a grant that an executor already holds.

## Impact

The change adds tables, routes under `/v1/operator/`, a page, a `privilege-broker-admin` command and two settings. It depends on the service core split and on `webauthn` 3.1.0, which are in the source, on the maintenance task of `add-service-observability`, and on the list of audit event names from its task 2.1 ([issue #156](https://github.com/mikomiel/privilege-broker/issues/156)), which is in the source. Deployers must take a database backup before the upgrade and must keep shell access to the broker host. The change is a trust boundary: each implementation pull request needs independent review and a human merge. Tracked in [issue #95](https://github.com/mikomiel/privilege-broker/issues/95); this design in [issue #94](https://github.com/mikomiel/privilege-broker/issues/94).
