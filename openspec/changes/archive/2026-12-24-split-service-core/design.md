## Context

The service is one process with one SQLite connection and one re-entrant lock. UniFi decisions and the PVE pickup run in a `BEGIN IMMEDIATE` transaction. PVE approval reads the request before its transaction, and PVE denial and cancellation use only the lock; [issue #118](https://github.com/mikomiel/privilege-broker/issues/118) corrects this first. Two processes can still share a database for a short time, for example during a restart, so SQLite and not the lock must protect each decision.

## Decisions

### 1. Modules

`core/` imports no provider and no `ui` module. A test checks this rule.

| Module | Owns | Comes from |
| --- | --- | --- |
| `core/identity` | Verified agent identity from the mTLS frontend | `pve/authorization.py` |
| `core/canonical` | Canonical JSON, SHA-256 and base64 helpers | `pve/common.py` |
| `core/signing` | The signing key: load, sign bytes, verify bytes, export the public key | `LeaseSigner` |
| `core/store` | Connection, lock, `transaction()` | `BrokerStore` |
| `core/migrations` | The numbered schema steps | `BrokerStore`, `unifi.py`, `ui/operator.py` |
| `core/audit` | Append one event in the transaction of the caller | `BrokerStore` |
| `core/passkeys` | Read of active credentials, counters, bootstrap enrollment | `BrokerStore` |
| `core/ceremony` | Challenges, their one-time use and the decision around a WebAuthn check | All three flows |
| `core/pickup`, `core/limits` | Pickup deadlines and request limits | Issues #104 and #114, not part of this change |

The lease claims, the PVE policy, the certificate rules and the PVE request table stay in `pve/`. The WebAuthn verifiers stay in `pve/service.py` too: the application factory creates them and gives them to each flow, so no module imports them from the PVE package. The UniFi proposal, grant and request table stay in `unifi.py`. Providers call the core with normal function calls, and the application factory connects them. There is no registry.

In the service, `core/signing` is the only module that names a signature algorithm for leases and grants. The certificate rules stay with the certificate code. The dispatcher, which verifies leases on the node, and the bridge, which makes SSH keys, also name Ed25519. They are not part of this change, so a later decision about algorithms must include them.

### 2. Moves keep the old names

Each move is a pure move in its own pull request. The old module re-exports the name, so it is the same object and not a copy. `BrokerStore` stays importable from `pve/service.py` and keeps its public methods. New code imports from `core/`. The private `_transaction` and `_audit` get public names. Task 2.2 removes `_audit`, because nothing calls it after the move. The last pull request removes `_transaction` after all callers use the public name.

### 3. Numbered migrations

`PRAGMA user_version` holds the number. The steps are an ordered list of functions in the source.

- At start, the broker takes the write transaction, reads the number, runs the missing steps, and writes the new number before the same commit. A failed step leaves the database as it was. A second process waits and then finds nothing to do. The broker also reads the number before it takes a lock: the last number needs no write, and a newer number stops the start.
- WAL mode is set before this transaction, because SQLite cannot change it inside one. SQLite also does not wait for a lock on that statement, so the broker repeats it for at most 5 seconds, as the dispatcher does. The write transaction waits for the same time. After that, the broker does not start.
- Step 1 is the present schema. It accepts an empty database and a database of every released version, because released versions did not write a number. It also creates the UniFi and console tables when these features are off, so that the schema does not depend on the configuration.
- A number that is higher than the last known step stops the start with a clear message. The broker changes nothing.
- The application factory starts the migration. Opening a store does not: it neither changes the schema nor writes a number. A host command can therefore work on a database from an earlier release.

### 4. One ceremony

A ceremony has an ID, a purpose (`sign-in`, `pve-approval`, `unifi-approval`), a subject, a document digest, a random 32-byte nonce and a deadline. The challenge is SHA-256 over a canonical encoding of the nonce, purpose, subject, digest and deadline. An assertion for one purpose or document cannot serve another. For an approval, the subject is the request ID. For sign-in, the subject is the operator console and the digest is empty.

- **Begin.** In a write transaction, delete expired ceremonies and store the new one. A request has at most 20 open ceremonies. One more replaces the oldest. Sign-in keeps its global limit. Two operators who open the same request do not cancel each other.
- **Consume.** The first write transaction deletes the ceremony and commits. The broker finds it by the challenge in the client data for approvals, and by `challenge_id` for sign-in, as today. The value from the browser is only a lookup key. The stored purpose and subject must be those of the route, and the deadline must not have passed. If the purpose or subject differs, the broker refuses and does not delete the ceremony. It writes no audit event for an unknown challenge, because anyone who can open the page could then fill the audit log. An attempt with another challenge does not consume the challenge of the operator.
- **Decide.** The second write transaction checks the deadline again, reads the request and the passkey again, computes the challenge from the current document, verifies the assertion, and writes the counter, the decision and the audit event together. Before the commit, the ceremony itself checks that a passkey was verified and that the deadline has not passed, so a caller cannot forget it.
- **Refuse.** A refusal after the challenge was consumed rolls back the second transaction, and then writes its own audit event in a separate transaction. The event names the purpose, the subject and a fixed reason, but no assertion data.

One function reads a passkey for every sign-in and approval. The ceremony gives its caller the passkey, the nonce and the deadline. The caller already holds the user handle and the raw authenticator data, client data and signature from the browser. It can store these as evidence. The core does not write them to the audit log or to other logs.

The list of permitted purposes is in the source and not in an SQL `CHECK`, because SQLite can change a `CHECK` only with a new table. A later feature adds its purpose there.

**Behaviour change:** a PVE or UniFi assertion that fails verification now uses up its challenge. Before, the operator could send a second assertion for the same challenge. The page asks for a new challenge on each click, so the operator only clicks again. After a refusal, the page says so. The audit log also gets the refusals. Other tasks change behaviour too: the transition fix, the browser hardening, the limit of 20 open challenges and the refusal to start on a newer schema number.

### 5. Order

1. Decide every PVE transition in its write transaction ([issue #118](https://github.com/mikomiel/privilege-broker/issues/118)). This is a fix, so it comes before the moves.
2. Add the browser hardening ([issue #117](https://github.com/mikomiel/privilege-broker/issues/117)), which `admin-passkey-management` needs in its design decision 9.
3. Move identity, canonical encoding and signing.
4. Move the store, the audit log and the passkey table access.
5. Add the numbered migrations.
6. Add the ceremony and use it for PVE approval.
7. Use it for UniFi approval and sign-in, and remove the old challenge code.

## Risks

- **A move hides a change.** Each move pull request contains only moved code, re-exports and imports. The existing tests pass without a change to their assertions.
- **A step fails on a real database.** Tests upgrade a database of each released schema, with rows in every state.
- **A downgrade after a later step.** See the rollback section.
- **Known limit: a caller can push out the challenge of an operator.** The approval options need no sign-in. A caller who has the approval URL can request them 20 times, and the oldest challenge is then gone. Today one call is enough. The operator gets a refusal and clicks again; the caller gets no authority. These controls limit it: the request ID in the URL is random, a request is open for at most 5 minutes, and each address has a rate limit, today 30 calls per minute for PVE and 60 for UniFi. That rate still permits 20 calls in one minute. The same caller can already deny the request, because a denial needs no passkey. The approval URL thus needs the same protection as before.

## Rollback

Steps 1 to 4 of the order change no stored data, so a deployer can return to the previous release. The later steps depend on the older release:

- **A release without schema numbers** ignores the number, the empty tables and the ceremony table. It starts on the upgraded database. An open approval page needs a reload, and decided requests do not change.
- **A release that checks numbers** refuses to start on a database with a later step. The ceremony table is such a step. A return from the ceremony release to the release with only the migrations thus needs the backup from before the upgrade, and loses the decisions that were made after it. To prevent this case, the migrations and the ceremony (tasks 3.1, 4.1 and 4.2) ship in one release.

### Restore of a backup

A restored database also takes back every decision that was made after the backup. A passkey that was removed since is active again, and so is an operator session that was ended. A denied or cancelled request can be pending again. A certificate or a UniFi grant that was already picked up can be available a second time, so an operation could run twice. If the backup is older than the first enrollment, the bootstrap enrollment is open again.

1. Stop the broker. Keep the replaced database file as evidence, because the restored one does not contain the later audit events.
2. Restore the backup, but do not start the broker until all request deadlines in it have passed. At the time of the backup, every stored deadline for a decision, a pickup, a lease or a grant is at most 5 minutes away, so wait until 5 minutes after that time. The clock of the host must be correct.
3. Before the service is reachable, compare the passkeys in the database with the passkeys that must be active, and remove the others. End all operator sessions. The host commands of [issue #95](https://github.com/mikomiel/privilege-broker/issues/95) do this; before they exist, the deployer changes the database by hand. That feature also adds invitations and registrations that can be open for up to 24 hours. A 5-minute wait does not end them, so cancel the restored ones too.
4. Keep bootstrap enrollment disabled, unless a new first passkey is necessary.
5. Start the broker. Check the result of recent operations on the target before a new request repeats one.

## Alternatives

- **One large pull request.** Fewer steps, but nobody can review a move and a behaviour change together.
- **A migration framework.** A new dependency for a short list of functions.
- **A provider plugin interface.** Two providers do not show what it must contain, and loaded code would run with signing authority.
