## ADDED Requirements

### Requirement: A node requires its own proof of approval
With the check turned on, the dispatcher MUST verify a passkey assertion over the approved request before it claims or runs an operation. It MUST also keep each present check of the lease and the policy. Only an option in the forced-command wrapper that root owns MAY turn the check on or off. The dispatcher MUST NOT take this setting from its input, the lease or the environment.

#### Scenario: Lease without a proof
- **WHEN** a valid lease arrives without a valid proof on a node with the check on
- **THEN** the dispatcher refuses it and runs nothing

#### Scenario: Broker states that no check is necessary
- **WHEN** an input or lease member says that the check is off
- **THEN** the dispatcher still requires the proof

#### Scenario: Older dispatcher gets the option
- **WHEN** a dispatcher that does not know the option starts with it
- **THEN** it stops with an error and runs nothing

### Requirement: A node records what it runs
With the check on, before it runs an operation, the dispatcher MUST write the request digest, key label, action and container to the system log of the node.

#### Scenario: Approved operation is logged
- **WHEN** the dispatcher claims an operation with a valid proof
- **THEN** the system log of the node gets the request digest, key label, action and container before the operation starts

### Requirement: Approver keys are independent of the broker
The dispatcher MUST take the public keys, their algorithms, the RP ID and the origin only from the local approver key file. The removal of a key MUST take effect at the next request without a call to the broker.

#### Scenario: Broker sends another key
- **WHEN** a proof names a credential that is not in the file, or a signature is from another key than the pinned one
- **THEN** the dispatcher refuses it

#### Scenario: Operator revokes a lost key
- **WHEN** a person with root removes the entry on the node
- **THEN** the next proof of that key is refused

### Requirement: The local files are protected
The approver key file MUST be a regular file of root with one link and without write access for group or others. Root MUST own each directory on its path, without write access for group or others, and no part of the path MAY be a symbolic link. With the check on, the same rules MUST apply to the claim database, except that the dispatcher account owns the file and its own directory. If a rule does not hold, the dispatcher MUST refuse each request.

#### Scenario: Parent directory is not safe
- **WHEN** another account can write any directory on the path, or a part of the path is a symbolic link
- **THEN** the dispatcher refuses each request

#### Scenario: Key file is missing or empty
- **WHEN** the approver key file is missing, invalid or has no key
- **THEN** the dispatcher refuses each request

### Requirement: The first key is proved without the broker
The guide MUST tell the operator to read the public key from the security key, or to prove a candidate key with a local random challenge that the security key signs. It MUST NOT tell the operator to trust a public key because the broker shows it. The dispatcher check command MUST print the fingerprint of each pinned key.

#### Scenario: Broker shows its own key
- **WHEN** the candidate key does not belong to the security key of the operator
- **THEN** the local verification fails and the operator does not pin it

### Requirement: The broker delivers the assertion with the lease
The broker MUST store the approved request, the deadline, the nonce and the verified assertion in the transaction that stores the approval, and MUST give them only with the lease. The signed lease fields and the ceremony MUST NOT change. The broker MUST refuse an assertion above 4 KiB of authenticator data, 4 KiB of client data or 8 KiB of signature before it stores the approval. It MUST NOT write the proof to a log, an audit event or a notification.

#### Scenario: Approval is held or withdrawn
- **WHEN** a worker asks for the lease during the hold or after a withdrawal
- **THEN** the broker gives neither the lease nor the proof

#### Scenario: Older components
- **WHEN** the previous minor release of the worker or the dispatcher gets a lease reply with a proof
- **THEN** the operation works as before

#### Scenario: Assertion is too large
- **WHEN** an assertion is above a size limit
- **THEN** the broker refuses the approval, and no lease exists

### Requirement: The proof binds the exact operation
The dispatcher MUST refuse a proof with unknown, missing or duplicate names, wrong types or base64url that is not canonical. It MUST calculate the digest of the signed request, which MUST be equal to the digest in the lease. The action and the container of the signed request MUST be equal to those that it runs. It MUST calculate the challenge itself, with the fixed purpose `pve-approval` and the approval ID of the lease as subject.

#### Scenario: Another operation
- **WHEN** a valid assertion for one action or container arrives with a lease for another one
- **THEN** the dispatcher refuses it

#### Scenario: Assertion for another purpose
- **WHEN** an assertion from an honest ceremony for sign-in, another provider, an identity change or a registration arrives as a proof
- **THEN** the dispatcher refuses it

#### Scenario: Duplicate name
- **WHEN** the input, the proof or the client data has a JSON name twice
- **THEN** the dispatcher refuses it

### Requirement: The client data and the signature are checked
The dispatcher MUST require the client data type `webauthn.get`, the calculated challenge, the pinned origin and no cross-origin frame. It MUST verify the signature with the pinned key and its pinned algorithm, which MUST be `ES256`, `ES384` or `EdDSA`. The base package MUST do this without a new dependency.

#### Scenario: Wrong client data type
- **WHEN** the client data has another type than `webauthn.get`
- **THEN** the dispatcher refuses the proof

#### Scenario: Bad signature
- **WHEN** the signature is not valid for the pinned key
- **THEN** the dispatcher refuses the proof

### Requirement: The authenticator data is checked
The dispatcher MUST require authenticator data of exactly 37 bytes with the SHA-256 of the pinned RP ID, with user presence and user verification set, and with the flags for backup eligibility, backup state, attested data and extensions clear.

#### Scenario: User verification is missing
- **WHEN** the authenticator data has user presence but not user verification
- **THEN** the dispatcher refuses the proof

#### Scenario: Synced passkey
- **WHEN** the flag for backup eligibility is set
- **THEN** the dispatcher refuses the proof

#### Scenario: Wrong length
- **WHEN** the authenticator data does not have 37 bytes
- **THEN** the dispatcher refuses the proof

### Requirement: The proof has a bounded time window
The dispatcher MUST accept a proof only from 300 seconds before to 180 seconds after its deadline, on the clock of the node. The guide MUST state that this does not prove recent consent.

#### Scenario: Late honest dispatch
- **WHEN** an approval in the last second, with the maximum hold, arrives with a valid lease and certificate not later than 180 seconds after the deadline
- **THEN** the dispatcher accepts its time

#### Scenario: Outside the window
- **WHEN** a proof arrives one second before or after the window
- **THEN** the dispatcher refuses it

### Requirement: One approval runs at most once on a node
Before it runs an operation, the dispatcher MUST claim the lease ID and the request digest in one durable transaction. A used request digest MUST NOT run again, also with another lease or assertion. The dispatcher MUST NOT delete claims. It MUST answer that a target is not on this node before it checks the proof and without a claim.

#### Scenario: Second lease for one approval
- **WHEN** another lease arrives with a request digest that was claimed
- **THEN** the dispatcher runs nothing, changes no claim and answers that the outcome is unknown

#### Scenario: Same lease again
- **WHEN** the same lease arrives again with a valid proof after a stored result
- **THEN** the dispatcher returns the stored result and runs nothing

#### Scenario: Process stops after the claim
- **WHEN** the dispatcher stops after the claim and before it stores a result
- **THEN** the outcome is unknown and the approval does not run again

#### Scenario: Container is on another node
- **WHEN** the approved container is not on this node
- **THEN** the dispatcher claims nothing, and the worker can try the next node

### Requirement: The check covers only what the person signed
The check MUST support only the six `ct.*` actions of the SSH dispatcher until a new signed request covers more. An executor MUST NOT state that it verifies the approval of an operation when the signed request does not cover its target kind, target and all arguments. An operation that needs an independent preview MUST stay blocked until that preview exists.

#### Scenario: Pull proposal with the present signed request
- **WHEN** an executor with the check on gets a proposal that the signed digest does not cover
- **THEN** it refuses the operation

#### Scenario: High-impact node operation
- **WHEN** a node operation or a policy change is requested and no independent preview exists
- **THEN** the product refuses it, whatever the assertion says
