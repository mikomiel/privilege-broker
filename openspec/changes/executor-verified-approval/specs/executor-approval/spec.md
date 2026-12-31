## ADDED Requirements

### Requirement: A node requires its own proof of approval
With the check on, the dispatcher MUST verify a passkey assertion over the approved request before it claims or runs an operation, and MUST keep each present check. Only an option in the forced-command wrapper of root MAY turn the check on or off.

#### Scenario: Lease without a proof
- **WHEN** a valid lease arrives without a valid proof, also when the input or environment says that no check is necessary
- **THEN** the dispatcher refuses it and runs nothing

### Requirement: A node records what it runs
With the check on, the dispatcher MUST write the request digest, key label, action and container to the system log before it runs an operation.

#### Scenario: Approved operation
- **WHEN** the dispatcher claims an operation with a valid proof
- **THEN** the system log has these values before the operation starts

### Requirement: Approver keys of a node are local and protected
With the check on, the dispatcher MUST take keys, RP ID and origin only from its approver key file, and accept only `ES256`. The file MUST be a regular file of root with one link and no write access for group or others. Root MUST own each directory on its path, without such access or a symbolic link. A missing, invalid or unsafe file MUST refuse each request.

#### Scenario: Ambiguous key file
- **WHEN** the file has an unknown or duplicate name, a duplicate credential ID or public key, no key, or an RP ID that is not the host name of its origin
- **THEN** the dispatcher refuses each request

#### Scenario: Broker sends another key
- **WHEN** a proof names a credential that is not in the file, or has a signature of another key
- **THEN** the dispatcher refuses it

### Requirement: The claim database is never replaced silently
With the check on, a missing, invalid or unsafe claim database MUST refuse each request. The database MUST belong to the dispatcher account, and each directory on its path to root or that account, with the other rules of the key file. Only a separate command MAY create an empty database, and only where none exists.

#### Scenario: Claim database is lost
- **WHEN** a request arrives and the claim database does not exist
- **THEN** the dispatcher refuses it and creates no database

### Requirement: An approver key is proved without the broker
The guide MUST tell the operator to prove each public key with a local random challenge that the security key signs, before the key is pinned. It MUST require a workstation and copy path that neither the broker nor a requesting agent can change, and a comparison of each pinned entry. The dispatcher check command MUST print the fingerprint of each pinned key.

#### Scenario: Candidate key of someone else
- **WHEN** the candidate key does not belong to the security key of the operator
- **THEN** the local verification fails and the operator does not pin it

### Requirement: The approval page is static and separate
The approval page MUST have its own origin, and its RP ID MUST be exactly its host name. It MUST be static, without session, storage, service worker, external script or background network request. It MUST return the assertion only to the broker origin of its configuration. It MUST refuse a new key with the backup eligibility flag. Its server MUST send CSP with `frame-ancestors 'none'` as an HTTP header.

#### Scenario: Request names another destination
- **WHEN** the input of the page names another broker origin
- **THEN** the page does not send an assertion there

### Requirement: The approval page signs only what it shows
The page MUST calculate the digest and challenge from the values that it shows, and MUST NOT take either as input. It MUST refuse unknown or missing names, wrong types, texts above the broker limits and a deadline in the past or more than 330 seconds ahead. It MUST show the action and container prominently, and requester, reason and source as claims that are not verified.

#### Scenario: Request with a digest or a far deadline
- **WHEN** the input has a digest, another unknown name or a deadline more than 330 seconds ahead
- **THEN** the page asks for no signature

#### Scenario: Snapshot prune
- **WHEN** the action is `ct.snapshot_prune`
- **THEN** the page shows the retention of its own configuration and takes no retention from its input

#### Scenario: Claim looks like an operation
- **WHEN** a reason has text or control characters that imitate an action or container
- **THEN** the page shows it as inert text among the claims

### Requirement: Page and broker write the same canonical JSON
The page MUST write the canonical JSON of the broker byte for byte, and MUST refuse a lone surrogate or a number that is not a safe integer. Shared test vectors MUST cover escapes, control characters and characters above U+FFFF.

#### Scenario: Different bytes
- **WHEN** the page writes other bytes than the node for the same request
- **THEN** the node refuses the proof

### Requirement: The page is hosted apart from the broker
The guide MUST require that the broker, its deployment path, proxy, DNS credentials and requesting agents cannot change the page files, its name resolution or hosting account, or use a certificate key that is valid for its name. The page host MUST serve nothing else, except the return from a sign-in that the hosting provider answers, and it MUST NOT be the broker host or proxy. The guide MUST require a byte comparison with the release and configuration, and MUST state what a node cannot detect.

#### Scenario: One party controls broker and page
- **WHEN** a deployer reads the limits of the check
- **THEN** the guide says that the node cannot detect this and that the protection falls back to the level without the page

### Requirement: A person publishes the page
The guide MUST require that a person compares the release and publishes it from a device on which no requesting agent runs, without a deploy token on the broker, an agent host or in a CI job. It MUST state that a limit on who can open the page is optional and does not protect its content, and that a sign-in page needs another origin. The broker and the node MUST NOT take such a limit as an approval.

#### Scenario: Sign-in in front of the page
- **WHEN** a person passes the sign-in of the hosting service but gives no valid assertion
- **THEN** neither the broker nor the node treats the request as approved

### Requirement: A configured broker sends PVE approvals to the page
With the approver key setting, the broker MUST accept a PVE approval only from a key in the file whose admin is active, for the origin and RP ID of the file, in the same ceremony. The broker MUST check key and admin in the approval transaction. A missing or invalid file MUST refuse each PVE approval. An approver key MUST NOT sign in, and a sign-in passkey MUST NOT approve PVE. Without the setting, PVE approval MUST work as before. UniFi approval and sign-in MUST NOT change.

#### Scenario: Refused approval at the broker
- **WHEN** a PVE approval with the setting uses a sign-in passkey or a key of a removed admin, or the file is missing or invalid
- **THEN** the broker refuses it

### Requirement: The broker delivers the assertion with the lease
With the setting, the broker MUST store the approved request, deadline, nonce and verified assertion in the transaction of the approval, and MUST give them only with the lease. The signed lease fields and the challenge format MUST NOT change. The broker MUST refuse an assertion above 4 KiB of authenticator data, 4 KiB of client data or 8 KiB of signature. It MUST NOT write the proof to a log, audit event or notification.

#### Scenario: Approval is held or withdrawn
- **WHEN** a worker asks for the lease during the hold or after a withdrawal
- **THEN** the broker gives neither lease nor proof

#### Scenario: Older components
- **WHEN** the previous minor release of the worker or dispatcher gets a lease reply with a proof
- **THEN** the operation works as before

### Requirement: The proof binds the exact operation
The dispatcher MUST refuse a proof with unknown, missing or duplicate names, wrong types or base64url that is not canonical. It MUST calculate the digest of the signed request, which MUST equal the digest in the lease. Its action and container MUST equal those that run. The dispatcher MUST calculate the challenge with the fixed purpose `pve-approval` and the approval ID of the lease.

#### Scenario: Another operation or purpose
- **WHEN** an assertion for another action, container or purpose arrives with a lease
- **THEN** the dispatcher refuses it

### Requirement: A prune uses the retention that the page shows
The approver key file MUST have the snapshot retention that the deployer gave to the page. With the approver key setting, the broker MUST refuse to approve `ct.snapshot_prune` when the retention in its policy is different. With the check on, the dispatcher MUST refuse it when the retention in the node policy is different. The guide MUST tell the deployer to change the page, key files and policies together, and that only the check on the node proves the retention of the node.

#### Scenario: Node policy has another retention
- **WHEN** a valid proof for `ct.snapshot_prune` arrives and the node policy has another retention than the approver key file
- **THEN** the dispatcher refuses it and deletes nothing

#### Scenario: Broker policy has another retention
- **WHEN** a person approves `ct.snapshot_prune` and the broker policy has another retention than the approver key file, also when no node has the check on
- **THEN** the broker refuses the approval

### Requirement: The assertion is checked completely
The dispatcher MUST require client data of type `webauthn.get` with the calculated challenge, the pinned origin and no cross-origin frame. It MUST require authenticator data of exactly 37 bytes with the hash of the pinned RP ID, user presence and verification set, and the flags for backup eligibility, backup state, attested data and extensions clear. It MUST verify the signature with the pinned key, without a new dependency.

#### Scenario: Assertion from a broker page
- **WHEN** the origin or RP ID hash is that of the broker
- **THEN** the dispatcher refuses the proof

#### Scenario: Synced passkey, missing verification or bad data
- **WHEN** a flag is wrong, or the client data type, data length or signature is wrong
- **THEN** the dispatcher refuses the proof

### Requirement: The proof has a bounded time window
The dispatcher MUST accept a proof only from 300 seconds before to 180 seconds after its deadline, on the node clock. The guide MUST state that the age limit of a signature also needs an honest page and a correct clock on the device of the person.

#### Scenario: Late honest dispatch
- **WHEN** an approval in the last second, with the maximum hold, arrives with a valid lease and certificate not later than 180 seconds after the deadline
- **THEN** the dispatcher accepts its time

### Requirement: One approval runs at most once on a node
Before it runs an operation, the dispatcher MUST claim the lease ID and request digest in one durable transaction. A used request digest MUST NOT run again, also with another lease or assertion. The dispatcher MUST NOT delete claims. It MUST answer that a target is not on this node without a claim and before it checks the proof.

#### Scenario: Second lease for one approval
- **WHEN** another lease arrives with a claimed request digest
- **THEN** the dispatcher runs nothing, changes no claim and answers that the outcome is unknown

#### Scenario: Same lease again
- **WHEN** the same lease arrives again with a valid proof after a stored result
- **THEN** the dispatcher returns that result and runs nothing

#### Scenario: Container is on another node
- **WHEN** the approved container is not on this node
- **THEN** the dispatcher claims nothing, and the worker can try the next node

### Requirement: The check covers only what the person signed
The check MUST support only the six `ct.*` actions of the SSH dispatcher until a new signed request covers more. An executor MUST NOT state that it verifies an approval when the signed request does not cover the target kind, target and all arguments. An operation that needs an independent preview MUST stay blocked until that preview exists.

#### Scenario: High-impact node operation
- **WHEN** a node operation or policy change is requested and no independent preview exists
- **THEN** the product refuses it, whatever the assertion says
