## Context

`broker_passkeys` holds a credential ID, an operator name, a public key and a signature counter. Enrolment is a one-time bootstrap. The operator console session is read-only, and each approval already needs its own assertion. This design keeps both properties and adds the identity lifecycle around them. Source facts come from the product at `eb49a27` and from `webauthn` 3.1.0. The core split and that library version are in the source.

The maintainer decided the admin model: several equal admins, named passkeys, the same approval rights, a fresh assertion for every change, recovery only from the broker host, no roles and no four-eyes rule.

## Goals

- Losing one authenticator does not lock out the operators.
- A stolen session cookie cannot change an identity or approve a request.
- Each identity change names its actor, its target and the evidence that authorized it.
- Every step can be rolled back, and a rollback does not silently restore a revoked passkey.

## Decisions

### 1. Data model

`broker_passkeys` stays the set of active credentials and keeps its four columns. Released versions insert four positional values and accept every row as valid. A new column would break their writes, and a "revoked" flag would be ignored after a rollback. Revocation therefore deletes the row.

| Table | Owns |
| --- | --- |
| `broker_admins` | `admin_id` (random UUID), `user_handle` (unique), `display_name`, `created_at`, `created_by`, `removed_at` |
| `broker_passkey_records` | One row per credential ever accepted: `credential_id`, `admin_id`, `name`, `public_key`, `backup_eligible`, `backed_up`, `created_at`, `last_used_at`, `revoked_at`, `revoked_by` |
| `broker_registrations` | Open registrations: purpose (`bootstrap`, `add`, `invitation`, `recovery`), creator, session, admin or proposed name, user handle, token hash, offered algorithms, candidate credential, deadline. A row with a credential ID is a candidate. The challenge is in `broker_ceremonies`, so a page can start again after a failed attempt |
| `broker_identity_pending` | One proposed change per session: canonical document, deadline. The broker computes the digest from the document |
| `broker_identity_events` | Applied changes, append-only: sequence number, time, kind, actor, target, canonical document, its digest, reference to the authorizing passkey, assertion evidence, notice state |

Each table comes with the task that first uses it, in its own schema step, because a released step never changes: the admins and the passkey records in task 2.1, the pending changes and the events in task 2.3, and the registrations in task 3.2.

Both request tables gain nullable `approved_admin_id` and `approved_passkey` columns. All released versions insert into them with named columns, so they continue to work. `approved_by` stays the display name at the time of approval.

- An admin is active while `removed_at` is null. A passkey is active while its row is in `broker_passkeys` and its admin is active.
- Two invariants hold after every change that comes from the network, once the first admin exists: at least one active admin has an active passkey, and the change did not take the last passkey from an active admin. Only the host command can break them.
- `broker_passkeys.operator` is a copy of the admin's display name for older releases and existing history columns. `admin_id` is the identity. Decisions never use the name, as [WebAuthn §5.4.3](https://www.w3.org/TR/webauthn-3/#dictionary-user-credential-params) requires.
- The identity revision is the highest sequence number in `broker_identity_events`.
- Display names are 1 to 100 characters after normalization, contain no control, bidirectional or zero-width characters, and are unique among active admins. The broker checks this again when it applies a change. These rules apply only to a name that is added or changed. A migrated name stays valid.
- The passkey record does not contain the algorithm. The change document and the registration contain it. For a stored passkey, the broker derives it from the public key when it shows the passkey. If it cannot, it shows "unknown", and the passkey stays in the list and can be revoked.
- Limits: 20 active admins, 10 passkeys per admin, 5 open invitations.
- Two names are the same when they differ only in case, width (NFKC) or the number of spaces. A passkey name is unique among the active passkeys of its admin.
- New user handles are 64 random bytes ([WebAuthn §14.6.1](https://www.w3.org/TR/webauthn-3/#sctn-user-handle-privacy)). A credential ID that has a record, active or revoked, cannot be registered again.
- The interface, logs and audit show a passkey by its name and a short SHA-256 reference. They never contain a credential ID, public key, token, challenge or assertion. The raw evidence in `broker_identity_events` is internal: no page, log, audit row or notice shows it. Sign-in and approval options still carry the active credential IDs, because existing passkeys may not be discoverable.

### 2. Migration of the existing passkey

The schema step of task 2.1 migrates the passkeys in one transaction. For each distinct `operator` value it creates one admin, and for each passkey it creates one record.

- The admin keeps the user handle that enrolment used, `SHA-256("pve-broker:" + operator)`. A discoverable passkey returns that handle, so a new random one would fail the user-handle check. The handle is a hash of a name and is weaker for privacy than a random one; it stays until that admin is replaced.
- The record gets the name `Passkey 1`, and unknown creation and last-use times. The migration does not invent dates. It does not read the public key, because a schema step calls no other module of the broker or of a dependency.
- `broker_operator_sessions` gains nullable `session_id`, `admin_id` and `credential_id` columns. Existing sessions are deleted, so operators sign in again. A session without an `admin_id` is not valid.
- The migration keeps existing names as they are, even when they break the new name rules.
- If any passkey exists, the migration records bootstrap as consumed. It never reopens enrolment.
- The public key, counter and `broker_passkeys` row do not change. The existing passkey signs in and approves without a new registration.

An older release can enrol a passkey on a migrated database that has no admin. At start the broker therefore adopts passkeys without a record, but only when no admin was ever created. In any other case such a passkey has no authority, and the broker audits it.

Bootstrap enrolment keeps its routes, key and one-time rule. Its registration creates the first admin, the record and the passkey in one transaction. It needs no assertion, because nobody can assert yet.

### 3. Authorization of a change

The order is: propose, show, assert, apply. Bootstrap (decision 2) and the host command (decision 7) are the only changes without an assertion, apart from signing out of the current session.

1. The browser sends a typed change with a valid session and the exact `Origin`. The broker validates it and stores a canonical document.
2. The broker returns its own summary of the stored document and WebAuthn options that list only the active passkeys of the session's admin.
3. The admin confirms the summary with a passkey. User verification is required.
4. The broker consumes the challenge and commits. A later failure cannot restore it.
5. In a second write transaction the broker reads the session, admin and credential again, verifies the assertion, checks the revision and both invariants, applies the change, and writes the event and the audit row. If it refuses, it rolls back and audits the refusal in its own transaction.

The canonical document is UTF-8 JSON with sorted keys and no optional whitespace:

```json
{"actor":"<admin_id>","change_id":"<uuid>","expires_at":0,"kind":"passkey.revoke","origin":"https://broker.example.test","params":{},"revision":0,"schema":"privilege-broker/identity-change/v1","session":"<session_id>"}
```

The shared ceremony derives the challenge as SHA-256 over a random 32-byte nonce, the purpose, the subject, the document digest and the deadline. The purpose separates sign-in, PVE approval, UniFi approval and identity change, so an assertion for one can never serve another. This change adds the purpose `identity-change`. Its subject is `change_id`, and its deadline is `expires_at` of the document. The event stores the purpose, document, nonce, passkey reference, authenticator data, client data and signature, so the evidence can be verified later with the public key in the record.

- `revision` stops a decision on stale state. Any applied change invalidates all other pending changes, and the admin must look again.
- The challenge of an identity change lives for 5 minutes, the [WebAuthn §15.1](https://www.w3.org/TR/webauthn-3/#sctn-timeout-recommended-range) default. Sign-in keeps its 120 seconds.
- The first attempt consumes a challenge that the broker finds, successful or not, and the broker audits a failure. A challenge that is unknown, or that belongs to another purpose or subject, is refused without a change and without an audit event. Such an attempt must not use up the challenge of an admin or fill the audit log.
- One session has one pending change. A new one replaces it. Each ceremony has its own challenge, so two admins who open the same request do not cancel each other, within the limit of decision 10.
- `webauthn` does not compare the user handle or reject cross-origin use. The broker therefore checks that a returned `userHandle` equals the admin's handle, and refuses `crossOrigin: true` or a `topOrigin` in registrations and assertions ([WebAuthn §7.2](https://www.w3.org/TR/webauthn-3/#sctn-verifying-assertion)).
- The library refuses a counter that does not increase. The broker keeps that refusal, because this is an approval authority, and audits it. Another passkey remains the way in. OWASP warns against automatic lockout for counters; no admin or passkey is disabled.

This follows the OWASP rules that a change of authorization method uses the current method, that the server generates what the user confirms, and that each authorization is unique and used once ([Transaction Authorization](https://cheatsheetseries.owasp.org/cheatsheets/Transaction_Authorization_Cheat_Sheet.html) 1.3, 1.5, 2.3, 2.10).

| Change | Actor | Extra rule |
| --- | --- | --- |
| Sign out of the current session | Its owner | No assertion; it removes only the caller's access |
| Rename a passkey or an admin | The owner | No admin edits another admin's names |
| Add a passkey | The owner | No admin adds a passkey to another admin |
| Revoke a passkey | Any admin | Asserted with a different passkey; refused for an admin's last passkey |
| Remove an admin | Any admin | Refused for the last active admin with a passkey; revokes all passkeys of that admin. An admin can remove themselves, also with the passkey that goes |
| Create, cancel or confirm an invitation | Any admin | See decision 5 |
| Revoke one session, an admin's sessions or all sessions | Any admin | Takes effect at once, including for the caller |

Asserting with a different passkey proves that a working passkey remains. That is stronger than a count.

**Routes.** The management routes are under `/v1/operator/`. Each new browser route refuses a caller with a configured mTLS identity of an agent, has its own rate limit and uses the shared limit for a request body. Refusals use the present codes: `access_denied`, `authentication_required`, `passkey_refused`, `request_state_conflict`, `invalid_request`, and `route_not_found` while the feature is off. Only the broker's own page reads these replies, so they need no new code.

### 4. Adding a passkey

The registration and its confirmation have 5 minutes each. Registration comes before authorization. The browser creates the credential, the broker verifies it and stores it as a candidate without authority. The change document then contains the SHA-256 of the candidate's credential ID and public key, its name and its algorithm. The assertion therefore covers the exact key that becomes active. If the assertion came first, script in the page could register a different key afterwards. The page confirms only the registration ID that it received for its own `create()` call. It never loads open registrations of this kind from the server, because a stolen cookie could have started them.

- `excludeCredentials` lists the active credentials of all admins. It discourages the use of one authenticator for two admins, but the broker cannot enforce this. The broker enforces that a credential ID is unique and belongs to one admin. That each approval names one person is thus an assumption about how admins use their authenticators.
- Options request `userVerification: required`, `residentKey: preferred` and attestation `none`.
- To replace a passkey, an admin adds another one, signs in with it and revokes the old one. There is no separate replace operation. An authenticator can hold only one discoverable passkey for the same user handle and overwrites the older one ([WebAuthn §5.4](https://www.w3.org/TR/webauthn-3/#dictdef-publickeycredentialcreationoptions)); `excludeCredentials` prevents this accident. To change the algorithm on the only authenticator, the admin first adds a second authenticator.

**Algorithms.** NIST announced on 2026-12-03 that it will publish a [more aggressive deprecation timeline](https://www.nist.gov/pqc/nist-statement-implications-recent-research-cryptographic-security) for quantum-vulnerable algorithms. As a matter of project policy, the [OWASP Passkey Security Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Passkey_Security_Cheat_Sheet.html) treats P-256 as broken and deprecates EdDSA. It asks relying parties to stop offering both now where users have a tested replacement, to remove them from the default offer by 2027-06-30, and to stop accepting them in managed deployments by 2027-12-31. This is a policy, not a proven break: neither source publishes an attack on P-256.

- The broker passes an explicit, ordered list to both the options and the verification call: ML-DSA-87, ML-DSA-65, ML-DSA-44, ES384, RS256. It never uses the library default, which changes between versions: 3.0.1 offers EdDSA, ES256 and RS256; 3.1.0 puts ES384 first; neither offers [ML-DSA](https://duo-labs.github.io/py_webauthn/advanced_use_cases.html), which both can verify.
- ES256 and EdDSA are added at the end of the list for added and invited passkeys when `PVE_BROKER_PASSKEY_LEGACY_ALGORITHMS` is `true`.
- Bootstrap and host recovery create the only way in. They always offer ES256 and EdDSA and never ES384: ML-DSA-87, ML-DSA-65, ML-DSA-44, RS256, ES256, EdDSA. Every release can verify such a passkey.
- The broker checks that the key matches its algorithm: P-384 for ES384, P-256 for ES256, Ed25519 for EdDSA, and at least 2048 bits for RSA. The library does not check the curve, and [WebAuthn §5.8.5](https://www.w3.org/TR/webauthn-3/#sctn-alg-identifier) requires it.
- An authenticator without a permitted algorithm can report a general error or return a key with another algorithm. In both cases the page says that the authenticator may not support the permitted algorithms and names the setting. An invited person is told to ask the admin.
- An existing ES256 or EdDSA passkey signs in and approves after the upgrade without a configuration change. The Security page shows "replacement recommended" for it. No date in the code disables a passkey, a registration or recovery. The end of acceptance needs a later change.
- **Expand before use.** A release offers an algorithm only when the previous release can verify it. ES384 needs `webauthn` 3.1.0. Release 0.7.0 is the first one with it: it verifies ES384 assertions, but neither offers nor registers ES384. A rollback by one release that opens the same database then never disables a passkey.

ML-DSA in authenticators, checked on 2026-12-23. "Reported" means one [secondary source](https://www.corbado.com/blog/are-passkeys-quantum-safe).

| Authenticator | Creates ML-DSA passkeys |
| --- | --- |
| 1Password 8.12.44 and later | Yes, except on iOS and through the native macOS autofill extension ([vendor](https://1password.com/blog/post-quantum-passkeys)) |
| YubiKey | New model: beta only, not for production ([vendor](https://www.yubico.com/pqc-beta-program/)). Version 5 and earlier: reported no |
| Dashlane | Reported yes |
| Google Password Manager, Apple Passwords, Windows Hello | Reported no; planned without a date for Google |
| Others | UNKNOWN |

Many operators therefore need the setting today. The operator guide must say so.

### 5. Invitation

A link that grants admin rights to whoever opens it is a bearer credential for the whole broker. The invitation therefore grants only the right to propose a passkey.

1. An admin proposes the new admin's name and asserts. The broker creates a 32-byte token, stores its SHA-256 and shows the link once.
2. The token is in the URL fragment, so it does not reach server logs or a `Referer` header. The page sends it in a request body. The first successful registration consumes it.
3. The invited person registers a passkey. The page shows a 12-character comparison code (60 bits), derived from the registration ID, the credential ID and the public key.
4. The invited person reads the code to an admin over a separate channel. The admin types that code. The page does not show it to the admin, and the broker refuses a wrong code. The admin then asserts a change that contains the candidate's hashes.
5. The new admin becomes active in that transaction. No session is created; the new admin signs in.

If someone intercepts the link and registers first, the invited person sees a used link and has no code to read. Registration and confirmation share one 24-hour deadline. Any admin can cancel an invitation. Confirmation is not a four-eyes rule: one admin can do both assertions. It is the assertion over the exact new passkey that the admin model requires.

### 6. Sessions

- The cookie keeps its current properties: random token, stored hash, `__Host-` prefix, `Secure`, `HttpOnly`, `SameSite=Strict`, absolute lifetime.
- Each request joins the session with an active admin and an active credential. Revocation works even if the deletion of a session row was missed.
- Revoking a passkey deletes its `broker_passkeys` row and the sessions that it opened.
- Removing an admin revokes all their passkeys in the same way, and deletes their sessions, pending changes, open registrations and the invitations that they created, in one transaction. A recovery registration is the exception: only the host can delete it. If its admin was removed meanwhile, `finish` makes the same admin active again.
- The list shows a random session reference, the admin, the passkey name, creation and expiry times, and marks the current session. It shows no client address, because the broker has no trusted source for one.
- There is no idle timeout. The console polls, so an open tab would never be idle, and the session is read-only. The absolute lifetime and revocation bound it.

### 7. Host-only recovery

`privilege-broker-admin` is a separate command. It works on the database file and has no network route. It refuses to run when its effective user does not own the database, so it cannot leave files that the service cannot open. It never migrates a database. `list`, `revoke` and `sign-out` also work on a database that this release did not open yet. There they use only the tables that exist and do not add one: without a session table, `sign-out` reports that there is no session. They refuse a database with a newer schema number and a path without a database.

| Command | Effect |
| --- | --- |
| `list` | Shows admins, passkey names, references and algorithms, sessions and open invitations |
| `revoke <reference> [--last]` | Revokes one passkey and records bootstrap as consumed. The last passkey of an admin needs `--last` |
| `sign-out (<session> \| --all)` | Deletes the session with this ID, or all sessions |
| `recover start (--admin <name> \| --new-admin <name>)` | Prints a one-time registration link, valid for 15 minutes |
| `recover finish --code <code> [--remove-others]` | Activates the candidate with that comparison code and revokes all earlier passkeys and sessions of the same admin |

- The new passkey has no authority until `finish` runs on the host. The printed link alone is useless to a person who reads a terminal log.
- `--remove-others` removes every other admin and passkey and all sessions in the same transaction. A hostile admin cannot act between two steps, delete the registration, or block `finish` with a name or a limit: the broker checks both after the removal.
- Recovery works while bootstrap enrolment is disabled or consumed, and while the management feature is off. It does not reopen bootstrap. Its registration page is not part of the feature switch.
- If the only passkey is stolen, `revoke` and `sign-out --all` stop the thief at once, and `recover start` creates the way back in.
- The command can run while the service runs. Every authority decision reads its rows inside the write transaction, so a second process cannot leave a stale decision. This applies to PVE and UniFi approval and to sign-in as well.
- On a migrated database, commands write the same events with the actor `host`. The command only stores the event. The maintenance task of the service sends the notice. On a database without the event table, a command writes only the audit row, and no notice follows. This is the only exception from the rule of one event and one notice for each applied change.

A reference or a session ID can be shortened to a prefix that fits only one. An empty value is refused, and so is `sign-out` without a value or `--all`, so an empty shell variable cannot end all sessions. A session of an earlier release has no ID, so only `--all` ends it.

A person with this access can already replace the database and read the signing keys. The command adds no authority; it replaces manual SQL edits.

### 8. Audit and notification

- Each applied change, its event and its audit row commit together or not at all.
- The audit row of each applied change has its own event name, in the list of event names in the source. `add-service-observability` never deletes the rows of a change that adds or removes an admin or a passkey. A new name, an ended session and a refusal follow the normal retention, so a refusal has another name than the change.
- Refused assertions, refused changes and used or expired tokens create bounded audit events without secrets. Decision 3 names the exception for a challenge that the broker does not find.
- Directly after the commit the broker makes the first attempt to send a notice. The reply to the admin does not wait for it. A crash can cause a second copy. A notice contains: kind, actor name, target name, time and broker origin. Names are neutralised as in request notices. It never contains a link that acts, a token or a comparison code.
- The event stores the notice state: pending, sent, failed or disabled. A failed notice does not undo or delay the change. The maintenance task of `add-service-observability` repeats a pending notice a bounded number of times, also after a restart. There is no second loop.
- The Security page shows the latest identity changes, so an operator without a configured notifier still sees them.

### 9. Browser hardening, a prerequisite

Script on the broker's origin can start a ceremony for a change that the page does not show. WebAuthn does not protect against this ([§13.4.8](https://www.w3.org/TR/webauthn-3/#sctn-code-injection)). The hardening of the present pages is in the source. The management feature cannot be enabled before every operator page, including the registration pages for bootstrap, invitations and recovery, has:

- `Content-Security-Policy: default-src 'none'; script-src 'nonce-<random>'; style-src 'nonce-<random>'; connect-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'`. The nonce is new for each response and is placed by the template, never by a filter that rewrites script tags ([OWASP CSP](https://cheatsheetseries.owasp.org/cheatsheets/Content_Security_Policy_Cheat_Sheet.html)). Inline `style` attributes move to classes, because a nonce does not cover them.
- `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, `Cross-Origin-Opener-Policy: same-origin`, and a `Permissions-Policy` that limits passkey creation and use to the broker's own origin.
- An exact `Origin` check on every `POST` from a browser, including a denial. A denial still needs no passkey and grants nothing. The existing `GET` routes for approval options store a challenge but grant nothing; browsers send no `Origin` on them, so they are exempt. New routes that store state use `POST`.

### 10. Module seams

The core split owns the shared parts, and its own change defines them. This change needs these seams:

| Seam | Contract used here |
| --- | --- |
| Store | A public write transaction; no access to private members |
| Migrations | Numbered; the step and the number commit together; a newer number refuses to start; a step calls no other module of the broker or of a dependency |
| Audit | Append inside the caller's transaction |
| Ceremony | Purpose and digest-bound challenge; one challenge per ceremony, not per request; expired challenges are deleted, and a request has at most 20 open ones, after which a new one replaces the oldest and that admin starts again; sign-in keeps its global limit; consumption commits before verification; returns the passkey that signed |
| Credential read | One function that every sign-in and approval uses |

New modules: `core/admins.py` (state, invariants, changes), `ui/admin.py` (routes), one template, and `pve/admin_command.py` for the `privilege-broker-admin` command, which follows the pattern of the worker command and needs the `server` extra. `core/identity` is the mTLS identity of agents and is separate. There is no plugin interface.

## Threat model

Assets: approval authority, the set of admins, the history shown by the console, and the evidence of who did what. The deployer's TLS frontend, host and authenticators are trusted until the matching row below.

| Threat | What the attacker gets | Controls | What equal rights means |
| --- | --- | --- | --- |
| Stolen session cookie | Reads the history, admin names and sessions until expiry. Can create pending changes without effect. | No change or approval without an assertion. Session list, revocation and absolute lifetime. | The cookie of any admin gives the same read access. No session is safer or more dangerous than another. |
| Malicious invited admin | Everything an admin can do: approve any request, invite others, and remove every other admin first. | Confirmation of the exact passkey, notices, events that name the actor, and "invited by" in the admin list. Host recovery with `--remove-others`. | There is no weaker trial role. The invitation is the trust decision. The first to act can win, and only the host can reverse it. |
| Stolen authenticator | Without its PIN or biometric: nothing, because user verification is required. With it, or with control of the account that syncs the passkey: full admin authority, including new passkeys and admins that stay after the revocation. | Another passkey of that admin, or any other admin, revokes it. If it is that admin's last passkey, another admin removes the admin, or the host revokes the passkey. Then review the events since the theft. | One weak authenticator lowers the security of the whole broker. Another admin does not need the victim's consent. |
| Compromised frontend or script on the origin | Can read pages and show one change while it requests an assertion for another. One user gesture authorizes one change, but that change can add a passkey that the attacker controls. One gesture can therefore give lasting full authority. A hostile frontend can also read cookies and forge the agent identity headers that it is trusted to set. | Hardening keeps out injected script, not a hostile frontend. Single-use, purpose-bound challenges. Notices use a separate channel. Response: repair the frontend, review the events, then recover with `--remove-others`. | A gesture by any admin is enough. More admins mean more gestures to abuse. |
| Host access as the service user or root | Everything: database, lease key, certificate key and recovery. | Out of scope for the product. The deployer limits host access and exports logs off the host. | Host access outranks every admin. It is the only recovery path and the only authority above equal admins. |

Accepted residual risks:

- Two hostile or careless admins, or one, can remove the rest. This follows from the decision to have no roles and no four-eyes rule.
- Revocation does not recall an approval that was given earlier. The broker can deny or cancel only a pending request, so an approval that is not picked up yet stays usable. For PVE, the pickup deadline and the lease both end at most 300 seconds after the approval. For UniFi, the pickup window of 90 seconds and then the grant of 90 seconds bound it. Only a closed or stopped service prevents a pickup earlier.
- An attacker who controls the channel between the invited person and the admin can impersonate the invited person. The comparison code needs a channel that the link did not use.
- Unauthenticated callers can read active credential IDs from the sign-in options, as today. Removal needs discoverable passkeys for all admins ([WebAuthn §14.6.3](https://www.w3.org/TR/webauthn-3/#sctn-credential-id-privacy-leak)).
- The local event table is evidence only while the host is trusted. An export off the host is separate work.

## Rollback

1. **Turn the feature off.** `PVE_BROKER_ADMIN_MANAGEMENT_ENABLED` defaults to `false`. With it off, the management routes return 404, while sign-in, approval, revocation state and host commands continue to work. This is the first choice and needs no database change.
2. **Older release that ignores schema numbers (0.7.0 and earlier).** It starts on the migrated database. Every active passkey can approve, which is the same right it had. Passkeys of removed admins and revoked passkeys stay unusable, because their rows are gone. There is no management and no user-handle check. After a new upgrade, sessions that the older release created are not valid.
3. **Older release that checks schema numbers.** It refuses to start. The deployer restores the backup from before the upgrade.

**Algorithms.** A passkey stops working in a release whose library does not know its algorithm. Releases up to 0.6.2 use `webauthn` 3.0.1: they verify ML-DSA, RS256, ES256 and EdDSA, but refuse ES384. The "expand before use" rule covers a rollback by one release. For a longer one, each admin keeps an older passkey until the new release is confirmed. The Security page says this when an ES384 passkey is added and when the last passkey with another algorithm is revoked. It does not block the revocation, because a stolen passkey must be revocable at once. Before a rollback, `list` shows the algorithm of each passkey. If only ES384 passkeys remain, use host recovery before the rollback; it creates a passkey that every release can verify. To use the same authenticator again, run `revoke` for its ES384 passkey first; nobody can sign in with it between `revoke` and `finish`.

**Backups.** A restored backup does not contain the passkeys, admins and identity events that were added after it. Those passkeys stop working, whatever their algorithm. Each admin therefore keeps one passkey from before the upgrade until the upgrade is confirmed. If nobody has one, use step 1. Keep the replaced database file as evidence.

Restoring a backup also restores its passkeys and sessions, including those revoked since. Before the service is reachable, run `list`, `revoke` and `sign-out --all` from the newer release on the restored database. They do not migrate it, so the older release can still open it. If no passkey remains, the older release has no way in, so use step 1.

## Alternatives

- **Roles or four-eyes.** Rejected by the maintainer for now. The event model names the actor, so a later change can add them.
- **Several passkeys on one operator.** Smaller, but approvals would not name a person.
- **Recent sign-in instead of an assertion per change.** A stolen cookie could act inside the window.
- **Invitation link that activates at once.** Simpler, but the link becomes an admin credential, and no assertion covers the new passkey.
- **Delay before the removal of another admin.** It protects against a hostile admin, but keeps a stolen passkey active when speed matters most.
- **Recovery codes.** A second secret with full authority and no phishing resistance.

## Open question

The default of `PVE_BROKER_PASSKEY_LEGACY_ALGORITHMS` is "off". It affects only added and invited passkeys. If ML-DSA and ES384 support stays rare when the feature is ready for release, the maintainer can change this default without another change to the design.
