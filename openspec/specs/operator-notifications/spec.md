# operator-notifications Specification

## Purpose
Deliver broker-owned approval notifications without making the requesting
agent or the notification transport an authorization authority.

## Requirements

### Requirement: Broker owns the approval notification
For each accepted request, the configured broker notification transport MUST send the operator its approval URL, operation, target, inert reason and expiry. Requesting agents MUST NOT choose the notification destination or suppress the configured notification. The supported transports MUST be Discord, which is the default, ntfy and Apprise API.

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

### Requirement: The operator selects one backend
`PVE_BROKER_NOTIFY_BACKEND` MUST select `discord`, `ntfy` or `apprise`; unset or empty means `discord`. A token file, `PVE_BROKER_NOTIFY_TOKEN_FILE`, is optional and only for `ntfy` and `apprise`. The broker MUST NOT start, and MUST NOT open the database, with another backend value, with a token file for `discord`, or with a token file that is missing, unreadable, empty or not printable ASCII without spaces. For `apprise`, the broker MUST also refuse a token file without a colon that has text on both sides. The error MUST name the setting and MUST NOT contain a value, path or token. The audit event of a sent notification MUST name the backend.

#### Scenario: Token file with Discord
- **WHEN** a token file is set and the backend is `discord`
- **THEN** the broker does not start and reports the setting

### Requirement: ntfy receives inert plain text
For `ntfy`, the broker MUST send each message as UTF-8 plain text of at most 4096 bytes with the complete approval URL, shortening only text that it did not create. The limit of each such text MUST apply to its inert form, and a shortened text MUST NOT end inside a replacement or a code point. With an approval URL of at most 160 characters, the message MUST have at most 1024 characters. The message MUST NOT contain Markdown escapes. Such text MUST NOT form a link, an address or a domain that a client turns into a link, and it MUST NOT contain `<!`, which some services expand to a mention. A new value of a UniFi change MUST NOT push the current name of the rule or list out of the message. No header MUST contain request text. The token MUST be sent only as `Authorization: Bearer`.

#### Scenario: Reason with a link
- **WHEN** a reason contains a URL or a bare domain
- **THEN** the message shows it visibly broken

### Requirement: Apprise API receives inert plain text
For `apprise`, the broker MUST send each message as one JSON `POST` with the fixed title `privilege-broker`, the message as `body`, the type `info` and the format `text`. The broker MUST NOT send a destination or a tag. The message MUST follow the text rules of the ntfy requirement, including the limit of 1024 characters. A service that reads Markdown in plain text can still format the text of a request. The login of the token file MUST be sent only as `Authorization: Basic`. A status that is not a success, also 401 and 424, MUST be recorded as failed delivery with the status.

#### Scenario: One of several services fails
- **WHEN** Apprise API answers with status 424
- **THEN** the broker records failed delivery, and it tries a notice of an identity change again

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
