# admin-identity Specification

## Purpose

Let several equal admins manage their own passkeys, invitations and sessions, with a fresh passkey assertion for each change and recovery only from the broker host.

## Requirements

### Requirement: Admins are equal and named
The broker MUST support several active admins, each with a random identifier, a display name and one or more named passkeys. It MUST NOT give one active admin more authority than another. Authority decisions MUST use the admin identifier, not a name.

#### Scenario: Admin is renamed
- **WHEN** an admin changes their display name
- **THEN** their identity, passkeys and authority do not change, and earlier records still identify the same admin

### Requirement: Each identity change needs a fresh bound assertion
The broker MUST apply an identity change only after a passkey assertion with user verification by the session's admin. The challenge MUST be random, bound to the purpose and to the digest of the exact change, usable once and valid for at most five minutes. The broker MUST generate the summary that the admin confirms. The only exceptions are signing out of the current session, the first enrolment while no admin exists, and the host command.

#### Scenario: Stolen session cookie
- **WHEN** a caller with a valid session proposes a change without a valid assertion
- **THEN** the broker applies nothing

#### Scenario: Change differs from the confirmed change
- **WHEN** an assertion that was made for one change is submitted for another
- **THEN** the broker refuses it and applies nothing, and the challenge of the first change stays usable

#### Scenario: Verification fails
- **WHEN** an assertion for the open challenge of a change does not verify
- **THEN** the broker applies nothing, consumes the challenge and audits the refusal

#### Scenario: State changed meanwhile
- **WHEN** another identity change was applied after the summary was shown
- **THEN** the broker refuses the stale change and requires a new confirmation

### Requirement: Registration proves the exact passkey
A new passkey MUST have no authority until an authorized change that contains the digest of its credential identifier and public key is applied. The broker MUST refuse a credential identifier that it has accepted before, for any admin. Registration options MUST exclude the active passkeys of all admins. The first enrolment and host recovery follow their own requirements.

#### Scenario: Registration is not confirmed
- **WHEN** a passkey is registered and the confirming assertion does not arrive before the deadline
- **THEN** the passkey cannot sign in or approve

#### Scenario: Passkey already belongs to an admin
- **WHEN** a registration returns a credential identifier that has an active or revoked record
- **THEN** the broker refuses it and audits the refusal

### Requirement: The last passkey cannot be revoked
Once an admin exists, a change from the network MUST leave at least one active admin with an active passkey, and MUST NOT take the last passkey from an active admin. The broker MUST check this in the transaction that applies the change. A passkey MUST NOT authorize its own revocation, except when its admin removes themselves and another active admin has an active passkey. Only the host command MAY revoke a last passkey.

#### Scenario: Last passkey
- **WHEN** a revocation would leave an active admin without a passkey
- **THEN** the broker refuses it and changes nothing

#### Scenario: Passkey confirms its own revocation
- **WHEN** an admin with two passkeys confirms the revocation of one of them with that same passkey
- **THEN** the broker refuses it and changes nothing, and the other passkey can confirm the revocation

#### Scenario: Another admin has no passkey
- **WHEN** the host revoked the last passkey of one admin and another admin makes an unrelated change
- **THEN** the broker applies the change

#### Scenario: Concurrent revocations
- **WHEN** two revocations that together would remove the last passkeys arrive at the same time
- **THEN** at most one is applied and the invariant holds

### Requirement: Revocation takes effect at once
Revoking a passkey MUST end its approval authority and the sessions that it opened. Removing an admin MUST revoke all their passkeys and end their sessions, pending changes, open registrations and the invitations that they created. It MUST NOT end a recovery that the host started. A revoked passkey, including one of a removed admin, MUST stay unusable when an earlier release opens the same database.

#### Scenario: Session of a revoked passkey
- **WHEN** a session that was opened with a revoked passkey is used
- **THEN** the broker refuses it

#### Scenario: Rollback after an admin was removed
- **WHEN** an earlier release opens the database after an admin was removed
- **THEN** no passkey of that admin can sign in or approve

### Requirement: An invitation grants only the right to propose a passkey
An invitation token MUST be random, stored only as a hash, valid for at most 24 hours and usable once. An invited admin MUST become active only after an active admin confirms the exact registered passkey with a fresh assertion. The page MUST show the invited person a comparison code that is derived from that passkey, and the confirming admin MUST enter it.

#### Scenario: Link is intercepted
- **WHEN** another person uses the invitation link first
- **THEN** the invited person sees a used link, and the registered passkey has no authority without confirmation

#### Scenario: Wrong comparison code
- **WHEN** the confirming admin enters a code that does not match the registered passkey
- **THEN** the broker refuses the confirmation

#### Scenario: Invitation expires or is cancelled
- **WHEN** an expired or cancelled invitation is used or confirmed
- **THEN** the broker refuses it and creates no admin

### Requirement: Sessions are visible and revocable
Every admin MUST be able to list all sessions without their tokens, and revoke one session, the sessions of one admin or all sessions. A session MUST be valid only while its admin and passkey are active.

#### Scenario: All sessions are revoked
- **WHEN** an admin confirms that all sessions are revoked
- **THEN** every session is refused on its next request, including the session that made the change

### Requirement: Recovery works only from the broker host
The broker MUST offer recovery only as a command on its host. No network route MUST start or finish it. The recovery link MUST be valid for at most 15 minutes and usable once, and its passkey MUST have no authority until the host command confirms its comparison code. Finished recovery MUST revoke the earlier passkeys and sessions of the recovered admin. Recovery MUST NOT reopen bootstrap enrolment and MUST NOT depend on the algorithm settings. The host command MUST NOT migrate a database.

#### Scenario: All authenticators are lost
- **WHEN** a person on the broker host starts recovery, registers a passkey and confirms its code on the host
- **THEN** the passkey becomes active, and the change is audited with the host as the actor

#### Scenario: Recovery link is leaked
- **WHEN** another person registers a passkey with the recovery link
- **THEN** it has no authority, because its code is not confirmed on the host

#### Scenario: Only passkey is stolen
- **WHEN** a person on the host revokes the only passkey and signs out all sessions
- **THEN** nobody can sign in or approve until recovery finishes on the host

#### Scenario: Host command gets an empty or unclear value
- **WHEN** the reference or the session ID is missing, empty, or starts more than one passkey or session
- **THEN** the host command changes nothing

#### Scenario: Last passkey without the option
- **WHEN** a person on the host revokes the last passkey of an admin without `--last`
- **THEN** the host command changes nothing, and says that recovery can be the only way back

#### Scenario: Restored database
- **WHEN** a person on the host lists and revokes passkeys and ends the sessions in a database that only an earlier release opened
- **THEN** the commands do this with the tables that exist, and the earlier release can still open the database

#### Scenario: Admin is removed during recovery
- **WHEN** another admin removes the admin whose recovery is open, and recovery then finishes
- **THEN** the recovered admin is active with the new passkey

#### Scenario: Hostile admin
- **WHEN** recovery finishes with the option to remove the others
- **THEN** all other admins, passkeys and sessions are removed in the same transaction

### Requirement: Identity changes are recorded
Each applied change MUST commit together with one event that names the actor, target, digest and assertion evidence. Refusals MUST be audited, except for a challenge that is unknown or belongs to another purpose or subject. Audit data, logs and the interface MUST NOT contain tokens, credential identifiers or session identifiers that grant access.

#### Scenario: Audit write fails
- **WHEN** the event cannot be stored
- **THEN** the change is not applied

#### Scenario: Challenge is unknown or belongs to something else
- **WHEN** an assertion arrives for a challenge that does not exist or that belongs to another purpose or subject
- **THEN** the broker refuses it and applies nothing, writes no audit row and consumes no challenge

### Requirement: Host changes are recorded without an assertion
The event of a change that the host command makes MUST name the host as the actor. It has no digest and no assertion evidence. On a database without the event table, which only an earlier release opened, the host command MUST write only the audit row. This is the only exception from the rule of one event for each applied change.

#### Scenario: Database without the event table
- **WHEN** the host command changes a database that only an earlier release opened
- **THEN** the change commits together with its audit row, and the command adds no table

### Requirement: Existing passkeys survive the migration
The migration MUST keep each existing passkey, its counter and its user handle, and create one admin for each existing operator. It MUST end existing sessions and MUST NOT reopen bootstrap enrolment. It MUST apply completely or not at all.

#### Scenario: Upgrade with one passkey
- **WHEN** a broker with one enrolled passkey is upgraded without a configuration change
- **THEN** that passkey signs in and approves without a new registration, whatever its algorithm is

#### Scenario: Older release enrolled the first passkey
- **WHEN** an earlier release enrolled a passkey on a migrated database in which no admin was ever created
- **THEN** the next start of the new release creates the admin for it, and the passkey signs in

#### Scenario: Migration fails
- **WHEN** the migration stops before it completes
- **THEN** the database keeps its previous state

### Requirement: Offered algorithms are explicit
The broker MUST offer an explicit list for new passkeys with ML-DSA first. It MUST offer P-256 and EdDSA for added and invited passkeys only when the deployer enables them. Bootstrap and recovery MUST always offer them and MUST NOT offer ES384. A release MUST NOT offer or register an algorithm that the previous release cannot verify.

#### Scenario: Authenticator supports only ES256
- **WHEN** registration fails because the deployer has not enabled ES256
- **THEN** the page says that the authenticator supports none of the offered algorithms, or may not support the permitted algorithms, and names the setting

#### Scenario: Algorithm was not offered
- **WHEN** a registration returns a key with an algorithm that the broker did not offer
- **THEN** the broker refuses it

### Requirement: Passkey algorithms are checked and shown
The broker MUST show the algorithm of each passkey, derived from its public key. If it cannot derive the algorithm, it MUST show it as unknown, and the passkey MUST stay visible and revocable. It MUST refuse a new key whose type, curve or size does not match its algorithm. A date MUST NOT disable a passkey, a registration or recovery.

#### Scenario: Key does not match its algorithm
- **WHEN** a registration returns a P-256 key that is labelled as ES384
- **THEN** the broker refuses it

#### Scenario: Algorithm is unknown
- **WHEN** the broker cannot derive the algorithm from a stored public key
- **THEN** the page and the host command show the passkey with the algorithm "unknown", and it can be revoked

#### Scenario: Existing ES256 passkey
- **WHEN** an admin with an ES256 passkey opens the Security page
- **THEN** the page recommends a replacement and the passkey continues to work

### Requirement: Operator pages are hardened before management is enabled
Every operator page MUST send a content security policy that permits only scripts and styles with a nonce that is new for each response, and that forbids framing. The broker MUST refuse a browser `POST` whose origin is not the broker origin, including the denial of a request. Identity management MUST be off by default.

#### Scenario: Denial from another origin
- **WHEN** a page on another origin submits a denial
- **THEN** the broker refuses it and the request stays pending

#### Scenario: Management is off
- **WHEN** identity management is not enabled
- **THEN** its routes return not found, while sign-in, approval and host recovery work
