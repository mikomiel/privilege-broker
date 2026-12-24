## ADDED Requirements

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
