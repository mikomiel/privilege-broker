Each task is one pull request of at most about 400 net lines, with its tests and documentation, unless it says otherwise. Each needs an independent review of the exact head, a public-content scan and a human merge. The feature stays off until task 5.2. All tasks refer to [issue #95](https://github.com/mikomiel/privilege-broker/issues/95).

## 1. Prerequisites, delivered by other changes

- [x] 1.1 Core split: the store, numbered migrations, audit writer, ceremony and credential read of design decision 10. [Issue #95](https://github.com/mikomiel/privilege-broker/issues/95)
- [x] 1.2 Browser hardening of design decision 9: response headers and `Origin` on denial in the service, nonces and no inline styles in the templates. [Issue #95](https://github.com/mikomiel/privilege-broker/issues/95)

- [x] 1.3 `webauthn` 3.1.0 with the same explicit algorithm list in the options and the verification call of the current enrolment. Release 0.7.0 is the first with it: it verifies ES384 assertions, but neither offers nor registers ES384. [Issue #95](https://github.com/mikomiel/privilege-broker/issues/95)

## 2. Data and authority

- [x] 2.1 Add the schema step with the admins, the passkey records, the approval and session columns, and the migration of the present passkeys. Test a database of each released schema, a failed migration, a second start, and an older release on the migrated database. [Issue #95](https://github.com/mikomiel/privilege-broker/issues/95)
- [x] 2.2 Bind bootstrap, sign-in, sessions and both approval paths to an active admin and passkey, and adopt a passkey that an older release enrolled. Check the user handle and `crossOrigin`. Test a fresh installation, revocation between options and assertion, and two admins on one request, for PVE and UniFi. Release 2.1 and 2.2 together. Needs 2.1. [Issue #95](https://github.com/mikomiel/privilege-broker/issues/95)
- [x] 2.3 Add the identity-change core without routes: canonical document, digest, revision, invariants, events, and the schema step with the pending changes and the events. Test every refusal, a consumed challenge after a failed verification, a challenge of another change, removal of an admin followed by an older release, two processes and a failed audit write. Add each new audit event name to the list in `core/audit.py`. The later audit retention, task 4.3 of `add-service-observability`, must never delete the events that change who can approve. Needs 2.1 and task 2.1 of `add-service-observability`. [Issue #95](https://github.com/mikomiel/privilege-broker/issues/95)

## 3. Recovery and notices

- [x] 3.1 Add `privilege-broker-admin` with `list`, `revoke` and `sign-out`. Replace the manual SQL for passkeys and sessions in the restore procedure of `docs/database.md` with these commands. Test the owner check, use while the service runs, a database of each released schema that this release did not open yet, a key with an unknown algorithm and the last passkey. Needs 2.3. [Issue #95](https://github.com/mikomiel/privilege-broker/issues/95)
- [x] 3.2 Add candidate registration with its schema step, algorithm choice and comparison code. Move bootstrap enrolment to them. Test duplicates, a curve that does not match, an RSA key that is too short, an algorithm that was not offered, and the message for an unsupported algorithm. Needs 2.3. The release that contains 1.3 is published. [Issue #95](https://github.com/mikomiel/privilege-broker/issues/95)
- [x] 3.3a Add the registration page and its routes for a link with a token. No command or route opens such a registration yet. Request `residentKey: preferred` for each new passkey. Test a leaked link, expiry, a second use, a replaced registration, another origin, a closed bootstrap, and that the token is in no log, audit row or reply. Needs 3.2. [Issue #95](https://github.com/mikomiel/privilege-broker/issues/95)
- [x] 3.3b Add `recover start` and `recover finish`. Test a wrong code, expiry of a candidate, the earlier passkeys of the admin, removal of the admin during recovery, `--remove-others` and recovery with the feature off. Needs 3.1 and 3.3a. [Issue #95](https://github.com/mikomiel/privilege-broker/issues/95)
- [x] 3.4 Add notices with delivery state. Send each one directly after the commit, and repeat it in the maintenance task a bounded number of times. Test failure, restart, a slow transport and a disabled transport. Needs 2.3 and the maintenance task, task 3.1 of `add-service-observability`. [Issue #95](https://github.com/mikomiel/privilege-broker/issues/95)

## 4. Security page

- [x] 4.1 Add the page, the setting that enables it, and the propose, show, assert and apply routes, with rename and session revocation as the first changes. Needs 1.2, 2.2, 2.3 and 3.4. [Issue #95](https://github.com/mikomiel/privilege-broker/issues/95)
- [x] 4.2 Add and revoke passkeys, with the algorithm and rollback notes. Test the last passkey and concurrent revocations. Needs 3.2 and 4.1. [Issue #95](https://github.com/mikomiel/privilege-broker/issues/95)
- [x] 4.3 Invite, confirm and remove admins. Test an intercepted link, a wrong code, cancellation and removal of the inviting admin. Needs 4.2. [Issue #95](https://github.com/mikomiel/privilege-broker/issues/95)

## 5. Source acceptance

- [ ] 5.1 Run the complete flow in a browser with virtual authenticators and synthetic data: upgrade, second passkey, invitation, removal, recovery, rollback on the same database and rollback to a backup. [Issue #95](https://github.com/mikomiel/privilege-broker/issues/95)
- [ ] 5.2 Complete the operator guide: settings, authenticator support, backup, recovery and rollback. Include the response to a suspected theft of a passkey: revoke it, end the sessions, then check the approvals that are not picked up. State that the broker cannot deny or cancel these, when each one ends, and that only a closed or stopped service prevents the pickup earlier. Then permit the feature to be enabled. Needs 3.3b, 4.3 and 5.1. [Issue #95](https://github.com/mikomiel/privilege-broker/issues/95)

A release, a deployment and runtime acceptance are separate. A deployer tests recovery on their own host before they enable the feature.
