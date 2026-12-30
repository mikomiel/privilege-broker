## ADDED Requirements

### Requirement: An executor requires its own proof of approval
For each action with the check turned on, the executor MUST verify a passkey assertion over the exact approval document before it runs the operation. A valid broker signature MUST NOT replace the assertion, and where the consumer has a broker signature the executor MUST require both. Only the local configuration of the executor MAY turn the check on or off.

#### Scenario: Broker signature without an assertion
- **WHEN** an operation has a valid broker signature and no valid assertion
- **THEN** the executor refuses it and runs nothing

#### Scenario: Broker states that no check is necessary
- **WHEN** a broker reply omits the assertion for an action with the check turned on
- **THEN** the executor refuses the operation

### Requirement: Pinned passkeys are independent of the broker
The executor MUST take public keys, the RP ID and the origin only from a local pin file. The file MUST be a regular file of root with one link and without write access for group or others, in a directory that only root can change. The executor MUST NOT follow a symbolic link to it. No broker message MAY add, replace or remove a pinned passkey. A revocation MUST take effect at the next check without a call to the broker.

#### Scenario: Broker sends a new public key
- **WHEN** a broker message names a key that is not pinned, or another key for a pinned credential ID
- **THEN** the executor uses only the pinned entry and refuses an assertion that it does not verify

#### Scenario: Operator revokes a lost key
- **WHEN** a person removes the entry on the executor host
- **THEN** the next assertion of that key is refused

#### Scenario: Another account can change the pin file
- **WHEN** group or others can write the pin file, or an account other than root can change its directory
- **THEN** the executor refuses all operations that need it

#### Scenario: Pin file is a link
- **WHEN** the pin file is a symbolic link or has more than one hard link
- **THEN** the executor refuses all operations that need it

### Requirement: The executor makes the document
The executor MUST make the approval document with a random nonce and store its exact bytes before it sends them. It MUST accept an approval only for a document in its own ledger, and MUST use only the stored bytes.

#### Scenario: Document from another source
- **WHEN** an envelope names a nonce and a document digest that the ledger does not have
- **THEN** the executor runs nothing and answers that it does not know the document

### Requirement: The document names the complete operation
The document MUST be canonical JSON with these names: schema, purpose, action, RP ID, executor, target, request ID, inputs, nonce, issue time and expiry. The purpose MUST be from a closed list in the product. The executor MUST check each input that the document names by digest, and use the checked bytes.

#### Scenario: Input changes after the signature
- **WHEN** one byte of a named input differs from its digest in the document
- **THEN** the executor refuses the operation

#### Scenario: Purpose without support
- **WHEN** an operation has a purpose that is not in the closed list
- **THEN** the executor makes no document for it, whatever its configuration says

### Requirement: The challenge binds the exact document
The challenge MUST be SHA-256 of the label `privilege-broker.executor-approval.v1`, one zero byte and the exact document bytes.

#### Scenario: Person signed another document
- **WHEN** an assertion was made for a document that differs in one byte, for example in its purpose or executor
- **THEN** the executor refuses it

#### Scenario: Assertion from a present ceremony
- **WHEN** an assertion for sign-in, a broker approval, an admin change or a registration is presented for a document
- **THEN** the executor refuses it

### Requirement: The assertion is fully checked
The executor MUST require the client data type `webauthn.get`, the computed challenge, the exact pinned origin, no cross-origin frame, the SHA-256 of the pinned RP ID, user presence, user verification, authenticator data without attested data or extensions, and a valid signature with the pinned key. The type and curve of the pinned key MUST match its algorithm. The base package MUST do these checks without a new dependency.

#### Scenario: User verification is missing
- **WHEN** the authenticator data has user presence but not user verification
- **THEN** the executor refuses the assertion

#### Scenario: Origin or RP ID differs
- **WHEN** the origin or the RP ID hash is not the pinned one, or the page was framed by another origin
- **THEN** the executor refuses the assertion

#### Scenario: Key does not match its algorithm
- **WHEN** the pin entry names `ES256` and its key is not a P-256 key
- **THEN** the executor refuses the assertion

### Requirement: A local limit and an expiry bound each approval
Before a claim, the executor MUST refuse a document outside its validity time, and an action, target or input outside its local limit, also with a valid assertion. It MUST check the time, the pins and the limit again immediately before the claim. The broker MUST NOT select the validity time.

#### Scenario: Valid assertion outside the limit
- **WHEN** the local limit no longer permits the target of a signed document
- **THEN** the executor refuses it

#### Scenario: Document is expired
- **WHEN** a document without a claim is presented at or after its expiry and no other process holds the lock
- **THEN** the executor refuses it and answers that this document did not run

#### Scenario: Approval becomes invalid before the claim
- **WHEN** the document expires, its pin is removed or the limit changes after the first check and before the claim
- **THEN** the executor makes no claim and runs nothing

### Requirement: One approval runs at most once
The executor MUST look up the nonce and the document digest in its ledger before it checks the time, the pins, the limit or the assertion. If the document was claimed, the executor MUST return its state and run nothing. It MUST commit a durable claim before it starts the operation.

#### Scenario: Used nonce
- **WHEN** an envelope with a claimed nonce is presented again
- **THEN** the executor runs nothing and returns the stored state, or answers that it does not know the document if the digest differs

#### Scenario: Reply is lost and the document expires
- **WHEN** the same envelope arrives after the expiry, after the removal of the key or after a change of the limit, and the operation ran before
- **THEN** the executor returns the stored state and not a refusal

#### Scenario: Ledger is lost
- **WHEN** a person makes a new ledger and an unexpired earlier envelope arrives
- **THEN** the executor runs nothing and answers that it does not know the document

### Requirement: An answer states only what the executor knows
When the ledger is missing, damaged or unreadable, the executor MUST run nothing, MUST make no document and MUST answer `unavailable`, which states nothing about what ran. The executor MUST answer that a document did not run only when it holds the lock and read the document as not claimed. An answer to an envelope with a wrong form MUST NOT state anything about a document in the ledger.

#### Scenario: Ledger is damaged after an operation
- **WHEN** the envelope of an operation that ran arrives and the ledger is missing, damaged or unreadable
- **THEN** the executor answers `unavailable`, and not that the document did not run or that it does not know the document

#### Scenario: Envelope with a wrong form
- **WHEN** an envelope does not have the correct size or form
- **THEN** the executor refuses it and states nothing about a document in the ledger

### Requirement: A live operation differs from a dead one
The executor MUST hold a lock that ends with its process from before the claim until it stored the result. It MUST hold the same lock while it makes a new document. Only a process that holds this lock MAY change a claim without a result to unknown.

#### Scenario: Replay during the operation
- **WHEN** the same envelope arrives while the operation runs
- **THEN** the executor answers that the operation is in progress, changes no state and starts nothing

#### Scenario: Same envelope before the claim
- **WHEN** the same envelope arrives while another process holds the lock and the document is not yet claimed
- **THEN** the executor answers `busy`, which says that the document can still run and that the caller can send the same envelope again, and not that it did not run

#### Scenario: New document while the lock is held
- **WHEN** a new document is requested while another process holds the lock
- **THEN** the executor makes no document and deletes no row

#### Scenario: Restart after the claim
- **WHEN** the executor stops after the claim and before it stores a result
- **THEN** the outcome becomes unknown and the operation does not run again

### Requirement: An unknown outcome blocks its target
While a target has an operation with an unknown outcome, the executor MUST refuse each new operation on that target, also with a valid new approval. Only a command on the executor host MAY clear the block, after a person confirms that they checked the target. The command MUST NOT make the earlier approval usable again.

#### Scenario: Person signs again after an unknown outcome
- **WHEN** a new operation is requested or approved for a target with an unknown outcome
- **THEN** the executor refuses it and names the earlier operation

#### Scenario: Person clears the block
- **WHEN** a person checks the target and confirms the command on the executor host
- **THEN** a new document for that target is possible, and the earlier envelope still returns the unknown state

#### Scenario: Broker tries to clear the block
- **WHEN** a broker message says that the outcome is known or that the block is cleared
- **THEN** the target stays blocked

### Requirement: The broker gives a pinned key no authority
The broker MUST only show the document and carry the assertion of an executor approval. It MUST NOT accept that assertion as a sign-in, an approval or an identity change, and MUST NOT issue an authorization from it.

#### Scenario: Executor assertion on a present route
- **WHEN** an assertion for an executor document is sent to a sign-in, approval or identity-change route
- **THEN** the broker refuses it

### Requirement: Present PVE formats do not change
The approval document and envelope MUST be separate objects. The PVE lease and certificate formats and the signed fields of `pve-grant-v1` MUST NOT change.

#### Scenario: Executor without the check
- **WHEN** a deployment does not turn the check on
- **THEN** the lease, certificate and dispatcher behaviour is byte-compatible with the present release
