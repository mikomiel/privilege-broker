## ADDED Requirements

### Requirement: Identity changes are notified
The configured notification transport MUST attempt at least once to send the operators a notice for each applied identity change, including a change made on the broker host. The notice MUST name the kind of change, the actor, the target and the time. A notice MUST NOT delay or undo the change. It MUST NOT contain a token, a comparison code, a credential identifier or a link that performs an action. The broker MUST record the delivery state and MUST NOT report a disabled transport as delivered.

#### Scenario: Passkey is added
- **WHEN** an admin adds a passkey and notifications are configured
- **THEN** the operators receive a notice that names the admin and the passkey name

#### Scenario: Transport is unavailable
- **WHEN** the transport fails after an identity change was applied
- **THEN** the change stays applied, the failed delivery is recorded, delivery is retried a bounded number of times and the console shows the change

#### Scenario: Recovery on the host
- **WHEN** recovery finishes while the broker service is stopped
- **THEN** the broker sends the notice after its next start

### Requirement: A change without an event has no notice
The broker MUST NOT send a notice for a change that the host command makes in a database without the event table, which only an earlier release opened. This is the only exception from the rule of one notice for each applied change.

#### Scenario: Database without the event table
- **WHEN** the host command changes a database that only an earlier release opened
- **THEN** the change has an audit row, and the broker sends no notice for it, also after an upgrade
