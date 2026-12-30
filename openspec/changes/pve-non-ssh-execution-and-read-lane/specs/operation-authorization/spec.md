## ADDED Requirements

### Requirement: Expiry checks use one half-open validity interval
All `pull`-mode PVE checks (and aligned cross-provider expiry checks under `#200`) MUST treat authorization validity as the half-open interval `[issued_at, expires_at)`: valid when `issued_at <= now < expires_at`, expired when `now >= expires_at` (SQL `expires_at > :now` for live rows, `expires_at <= :now` for expired rows). Pickup windows in `pull` mode MUST be 90 seconds after approval and `pve-grant-v1` TTL MUST be at most 90 seconds.

#### Scenario: Claim arrives at exact expiry second
- **WHEN** `POST /v1/pve/requests/{request_id}/claim` executes with `now == expires_at`
- **THEN** the broker refuses the claim as expired and issues no grant

#### Scenario: Recovery is called one second before grant ends
- **WHEN** `GET /v1/pve/requests/{request_id}/recovery` executes with `now < grant_expires_at`
- **THEN** the broker refuses with HTTP 409 (`request_state_conflict`) because the grant window is still open

### Requirement: Pull claim, SSH certificate issuance, and approval withdrawal are mutually exclusive
The broker MUST serialize pull claiming (`claimed_at`), SSH certificate issuance (`certificate_fetched`), and approval withdrawal (`status = 'cancelled'`) inside one SQLite write transaction using conditional `UPDATE ... WHERE` checks requiring `claimed_at IS NULL`, `COALESCE(certificate_fetched, 0) = 0`, and `expires_at > :now`. At most one transition MAY succeed for any request. Legacy `execution_mode = 'ssh'` rows MUST remain unclaimable via `/v1/pve/*`, and `execution_mode = 'pull'` rows MUST never receive an SSH certificate or legacy lease.

#### Scenario: Approval withdrawal races with pull claim
- **WHEN** an operator withdrawal and an executor claim execute concurrently for the same approved unclaimed pull request
- **THEN** exactly one succeeds and the other receives HTTP 409 (`request_state_conflict`) without issuing a grant after cancellation

#### Scenario: Approval withdrawal races with SSH certificate issuance
- **WHEN** an operator withdrawal and an SSH certificate fetch execute concurrently for the same approved legacy SSH request
- **THEN** exactly one succeeds and the other receives HTTP 409 (`request_state_conflict`) without issuing a certificate after cancellation

### Requirement: `denied_targets` fails closed on overlap and always wins
In Policy `version: 3`, `denied_targets` (`{"ct": [...], "vm": [...]}`) MUST override every mutation and read grant. The canonical policy loader MUST reject any policy file with any overlap between `denied_targets` and either `mutations` or `reads` in the matching guest namespace. The loader MUST also report a canonical `policy_revision` digest distinct from schema `version`.

#### Scenario: Policy v3 lists a target in both `denied_targets` and `mutations`
- **WHEN** container `7001` appears in `denied_targets.ct` and in `mutations.ct["ct.reboot"]`
- **THEN** policy loading fails closed with `PolicyError`

#### Scenario: Policy v3 lists a target in both `denied_targets` and `reads`
- **WHEN** container `7001` appears in `denied_targets.ct` and in `reads.ct["ct.logs"]`
- **THEN** policy loading fails closed with `PolicyError`

### Requirement: Operator-visible trust limits are stated explicitly for high-impact operations
Authorization specifications and approval views MUST distinguish what the broker verifies (active admin passkey WebAuthn assertion bound to the canonical digest and, in Wave 3, `pre_state_digest`) from what the node executor independently verifies (broker Ed25519 grant signature, digest, TTL, locality, and local Policy v3). Because the executor cannot cryptographically attest what the operator's browser visually rendered, Wave 3 high-impact node operations (`#404`) MUST NOT be enabled until that display-trust limit (`#141`) is explicitly disclosed and separately reviewed.

#### Scenario: High-impact node operation lacks display-trust review
- **WHEN** Wave 3 node operations are evaluated without an accepted `#141` trust-limit review
- **THEN** those actions remain excluded from active grantable policies

## MODIFIED Requirements

### Requirement: Authorization is scoped and verifiable
Authorization MUST be short-lived, signed and bound to the approved request (`request_digest`, matching `broker_requests.digest`), canonical execution arguments (`arguments_digest`, stored separately in `broker_requests.arguments_digest` for `pull` requests), `policy_version` (integer `2` or `3` in `pve-grant-v1`, with optional `policy_revision` for `#143`), executor audience (or bound `executor` mTLS identity in `pve-grant-v1`) and one dispatch. Executors MUST reject invalid signatures, incompatible schemas, mismatched `policy_version` (or pinned `policy_revision`), wrong audiences or executor identities, altered arguments, expired authorization (`now >= expires_at`), and scope outside current policy or inside `denied_targets`.

#### Scenario: Authorized arguments are altered
- **WHEN** a valid authorization for one target is presented for another target
- **THEN** the executor rejects it without performing an operation

#### Scenario: Pull grant carries a mismatched policy version
- **WHEN** a `pve-grant-v1` carries `policy_version: 2` and the executor runs Policy `version: 3` (or vice versa)
- **THEN** the executor rejects it without persisting an executable claim or dispatching

#### Scenario: Pull grant is presented to the wrong executor
- **WHEN** a `pve-grant-v1` signed for `pve-node-a.example.test` is verified by `pve-node-b.example.test`
- **THEN** `pve-node-b.example.test` rejects it without persisting an executable claim or dispatching
