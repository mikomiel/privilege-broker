# operation-authorization Specification

## Purpose
Bind an authenticated agent's requested operation to human approval and a
narrow authorization that a trusted executor can enforce.

## Requirements

### Requirement: Request identity is authenticated
The broker MUST derive authorization identity from verified transport context, never from requester text or a self-reported hostname. It MUST deny requests without a recognized authenticated identity.

#### Scenario: Caller claims another identity
- **WHEN** request text names an allowed agent but the authenticated identity is absent or different
- **THEN** the broker denies access or uses only the verified identity, without granting the claimed identity's permissions

### Requirement: Human approval binds the immutable request
The broker MUST bind passkey approval to the operation, target, parameters, requester, key binding and deadline. It MUST verify the challenge, relying-party origin and user verification. Denied, expired, modified or already consumed requests MUST NOT issue authorization.

#### Scenario: Request changes after approval begins
- **WHEN** an operation or its target differs from the immutable request associated with the passkey challenge
- **THEN** no authorization for the changed operation is issued

#### Scenario: Request expires before approval
- **WHEN** the operator submits approval after its deadline
- **THEN** the broker refuses approval and records the expiry

### Requirement: Authorization is scoped and verifiable
Authorization MUST be short-lived, signed and bound to the approved request, execution arguments, policy version, executor audience and one dispatch. Executors MUST reject invalid signatures, incompatible schemas, wrong audiences, altered arguments, expired authorization and scope outside current policy.

#### Scenario: Authorized arguments are altered
- **WHEN** a valid authorization for one target is presented for another target
- **THEN** the executor rejects it without performing an operation

### Requirement: Ambiguous authorization does not authorize a retry
The broker MUST NOT issue a second certificate for a consumed approval. Execution MUST use durable replay protection. A lost reply or an ambiguous execution outcome MUST NOT be reported as success or trigger blind redispatch.

#### Scenario: Certificate reply is lost
- **WHEN** the broker has consumed the certificate issuance gate but the worker did not receive the reply
- **THEN** repeated issuance is refused and the agent receives an explicit failure rather than a replacement authorization

### Requirement: One passkey ceremony protects every decision
The broker MUST use the same ceremony for operator sign-in and for the approval of every provider. A challenge MUST be random, short-lived and bound to one purpose, one subject and the digest of the document that the operator decides on. The broker MUST refuse a challenge after its deadline, and a challenge with another purpose or subject than the route. The broker MUST consume a challenge before it verifies an assertion, and MUST read the credential in the transaction that writes the decision.

#### Scenario: Assertion for another purpose
- **WHEN** a valid assertion for operator sign-in or for one provider is sent as an approval for another provider
- **THEN** the broker refuses it and issues no authorization

#### Scenario: Challenge belongs to another request
- **WHEN** an assertion uses the challenge of another request, also if both requests have the same digest
- **THEN** the broker refuses it, and the challenge stays usable for its own request

#### Scenario: Challenge has expired
- **WHEN** an assertion for sign-in or for an approval arrives after the deadline of its challenge
- **THEN** the broker refuses it and starts no session and issues no authorization

#### Scenario: Challenge is used again
- **WHEN** an assertion uses a challenge that an earlier attempt consumed, also if that attempt failed
- **THEN** the broker refuses it, and the operator can start a new ceremony

#### Scenario: Attempt with another challenge
- **WHEN** a failed attempt for the same request uses a challenge that is not the challenge of the operator
- **THEN** the challenge of the operator stays usable

#### Scenario: Assertion is refused
- **WHEN** the broker refuses an assertion after it consumed the challenge
- **THEN** it writes no decision, and the audit log keeps one event with the purpose, the subject and the reason, without assertion data, and the page tells the operator to start again

#### Scenario: Two operators open one request
- **WHEN** a second operator starts an approval of the same pending request
- **THEN** the challenge of the first operator stays usable until its deadline or until the limit of open challenges replaces it

#### Scenario: Passkey is removed during the ceremony
- **WHEN** the passkey is no longer active when the broker writes the decision
- **THEN** the broker refuses the decision

### Requirement: Schema changes are numbered and atomic
The broker MUST apply each schema step and its number in one transaction. It MUST refuse to start on a database with a newer number than it knows, and MUST NOT change that database.

#### Scenario: A step fails
- **WHEN** a schema step fails at start
- **THEN** the database keeps its previous schema, data and number, and the broker does not start

#### Scenario: Database already has the last number
- **WHEN** a release opens a database with the number of its last step
- **THEN** it runs no step and takes no write lock for the schema

#### Scenario: Two processes start together
- **WHEN** two processes open the same older database at the same time
- **THEN** each step runs once and both processes see the complete schema

#### Scenario: Database stays locked at start
- **WHEN** another process holds the database lock for longer than the waiting time
- **THEN** the broker does not start and changes nothing

#### Scenario: Host command opens an older database
- **WHEN** a command on the broker host opens a database from an earlier release
- **THEN** the schema and the number do not change

#### Scenario: Database from a newer release
- **WHEN** a release opens a database with a higher number than its last step
- **THEN** it reports the mismatch and stops without a change

### Requirement: Approval authority comes from an active admin passkey
The broker MUST accept an approval only from an active passkey of an active admin, and MUST read both in the transaction that records the approval. Every active admin MUST have the same approval authority. The approval record MUST identify the admin and the passkey independently of their names. A sign-in assertion or an identity-change assertion MUST NOT approve a request.

#### Scenario: Another admin approves
- **WHEN** a second active admin approves a pending request with their own passkey
- **THEN** the broker authorizes the request and records that admin and passkey

#### Scenario: Passkey is revoked during approval
- **WHEN** a passkey is revoked after the approval options were issued and before the assertion arrives
- **THEN** the broker refuses the approval and the request stays pending

#### Scenario: Two admins open the same request
- **WHEN** two admins start to approve the same request and the first one finishes
- **THEN** the first approval is valid and the second is refused as already decided

#### Scenario: Assertion for another purpose
- **WHEN** an assertion that was made for sign-in or for an identity change is submitted as an approval
- **THEN** the broker refuses it and issues no authorization
