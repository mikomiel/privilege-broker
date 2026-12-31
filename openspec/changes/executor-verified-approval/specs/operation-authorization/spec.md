## MODIFIED Requirements

### Requirement: Approval authority comes from an active admin passkey
The broker MUST accept an approval only from an active passkey of an active admin, and MUST read both in the transaction that records the approval. The only exception: with the approver key setting, a PVE approval needs an approver key of an active admin instead. Every active admin MUST have the same approval authority. The approval record MUST identify the admin and the passkey or key independently of their names. A sign-in assertion or an identity-change assertion MUST NOT approve a request.

#### Scenario: Another admin approves
- **WHEN** a second active admin approves a pending request with their own passkey, and the approver key setting does not apply to it
- **THEN** the broker authorizes the request and records that admin and passkey

#### Scenario: Another admin approves with the approver key setting
- **WHEN** a second active admin approves a pending PVE request with their own approver key
- **THEN** the broker authorizes the request and records that admin and key

#### Scenario: Passkey is revoked during approval
- **WHEN** a passkey is revoked after the approval options were issued and before the assertion arrives
- **THEN** the broker refuses the approval and the request stays pending

#### Scenario: Two admins open the same request
- **WHEN** two admins start to approve the same request and the first one finishes
- **THEN** the first approval is valid and the second is refused as already decided

#### Scenario: Assertion for another purpose
- **WHEN** an assertion that was made for sign-in or for an identity change is submitted as an approval
- **THEN** the broker refuses it and issues no authorization
