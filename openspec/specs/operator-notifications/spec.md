# operator-notifications Specification

## Purpose
Deliver broker-owned approval notifications without making the requesting
agent or the notification transport an authorization authority.

## Requirements

### Requirement: Broker owns the approval notification
For each accepted request, the configured broker notification transport MUST send the operator its approval URL, operation, target, escaped reason and expiry. Requesting agents MUST NOT choose the notification destination or suppress the configured notification. The first supported transport MUST be Discord.

#### Scenario: Agent creates an allowed request
- **WHEN** an authenticated agent creates a policy-allowed request and notifications are configured
- **THEN** the broker sends the approval information to the operator-configured destination

### Requirement: Notification failure does not grant authority
The broker MUST audit notification success or failure without leaking transport credentials. Failed delivery MUST NOT approve a request or invalidate a successfully created request. A disabled transport MUST NOT be reported as successful delivery.

#### Scenario: Notification endpoint is unavailable
- **WHEN** the notification send fails after request creation
- **THEN** the request remains pending, the agent retains its approval URL and the audit records failed delivery without credentials

### Requirement: Agent observes authorization and outcome separately
The authenticated agent MUST be able to read its request's approval state and execution outcome. Pending, denied, expired, authorized, executing, succeeded, failed and uncertain outcomes MUST remain distinguishable. Notification delivery and human approval MUST NOT be reported as successful execution.

#### Scenario: Approval precedes dispatch
- **WHEN** an operator approves a request but its executor has not completed
- **THEN** agent status identifies the authorization state without claiming successful execution

### Requirement: A configured destination is usable at start
When a notification destination file is configured, the broker MUST NOT start if the file is missing, unreadable or empty, or if its content is not a usable URL. A usable URL is an `https` URL with a host, or an `http` URL to a loopback address, and has no user information, white space, control character or invalid port. The error MUST name the setting and the kind of problem, and MUST NOT contain the path or any part of the content. The broker MUST NOT follow a redirect from the destination, and MUST record a redirect as failed delivery.

#### Scenario: The file cannot be used
- **WHEN** the setting has a value and the file is missing, unreadable or empty
- **THEN** the broker does not start, opens no database and reports the setting and the kind of problem

#### Scenario: The content is not a usable URL
- **WHEN** the file has a URL that is not usable
- **THEN** the broker does not start, opens no database and reports the setting without any part of the URL

#### Scenario: The destination redirects
- **WHEN** the destination replies to a notification with a redirect
- **THEN** the broker sends nothing to the target of the redirect and records failed delivery

#### Scenario: The operator repairs the file
- **WHEN** the operator repairs the file or removes the setting and starts the broker again
- **THEN** the broker starts

### Requirement: Disabled notifications are visible
Notifications are optional. When no destination file is configured, the broker MUST start and MUST write one visible log line that notifications are off.

#### Scenario: No destination is configured
- **WHEN** the broker starts without the setting or with an empty value
- **THEN** it serves requests, and its log has one line that notifications are off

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
