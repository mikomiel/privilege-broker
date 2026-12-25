# agent-api Specification

## Purpose

Give agents and other clients one stable contract to create a request, to continue after it and to understand a refusal.

## Requirements

### Requirement: Each refusal has a stable code
Each JSON refusal that the application makes MUST contain a text in `detail` and a `code` from one documented list. The code of a reason MUST NOT change, and one reason MUST have the same code on every route. The HTTP status of a present refusal MUST NOT change. A code MUST NOT show more than the status and text show.

#### Scenario: Request has expired
- **WHEN** an agent asks for the lease of an expired request
- **THEN** the reply has the same status as before and the code for an expired request

#### Scenario: Request limit is reached
- **WHEN** the request limiter refuses a call
- **THEN** the reply has `detail` and a code that differs from the code for too many pending requests

#### Scenario: Unknown path or method
- **WHEN** a caller uses a path or method that does not exist
- **THEN** the reply also has a code

#### Scenario: Passkey check fails
- **WHEN** a passkey check fails for any reason
- **THEN** each reply has the same code

#### Scenario: Client does not know the code
- **WHEN** a supplied client gets an unknown code or no code
- **THEN** it decides from the HTTP status

### Requirement: A create reply tells the client how to continue
The create reply of each provider MUST contain the approval link, the deadline and the time until the next status call. A status reply MUST contain the deadline and that time, or `null` when no change is expected. The time MUST NOT change a deadline or a request limit.

#### Scenario: PVE request is created
- **WHEN** an agent creates a PVE request
- **THEN** the reply contains the same approval link as the notification

#### Scenario: Request is final
- **WHEN** an agent reads a denied request
- **THEN** the time until the next call is `null`

### Requirement: A repeated create call makes no second request
Each provider MUST accept an optional idempotency key for a create call. The key MUST belong to one provider and one authenticated identity. With the same key and input, the broker MUST return the first request with its present status. This call MUST NOT create a row, send a notification, extend a deadline or give authority; it MAY only store that the deadline is over, as a status call does. With the same key and different input, it MUST refuse the call. A call without a key MUST work as before.

#### Scenario: Create reply is lost
- **WHEN** a client repeats a create call with the same key and input
- **THEN** it gets the first request, and only one request and one notification exist

#### Scenario: Input differs
- **WHEN** the same identity uses the key with another target, reason, SSH key, proposal or source address
- **THEN** the broker refuses the call and does not change the first request

#### Scenario: Another identity uses the key
- **WHEN** another identity uses the same key
- **THEN** the broker creates a separate request and does not show that the first one exists

#### Scenario: Two processes get the same key
- **WHEN** two processes with the same database get the same create call at the same time
- **THEN** one request exists and both replies name it

#### Scenario: First request is final
- **WHEN** the first request was denied or has expired and its row still exists
- **THEN** the reply shows that status, and the request does not become pending again

#### Scenario: Pending limit is reached
- **WHEN** the identity has the maximum number of pending requests and repeats a call with a known key
- **THEN** it gets the first request

#### Scenario: Key is not valid
- **WHEN** the header is repeated or is not a UUID
- **THEN** the broker refuses the call and creates no request
