# service-monitoring Specification

## Purpose

Show whether the broker can take and store decisions, without request data and without a change of authority.

## Requirements

### Requirement: Monitoring paths need their own token
The broker MUST answer `GET /ready` and `GET /metrics` only for a caller with the monitoring token that the deployer configured. In every other case, the reply MUST be the same as for a path that does not exist. The broker MUST NOT start when a token file is configured but cannot be used. The token MUST NOT give access to any other function.

#### Scenario: Token is wrong or not configured
- **WHEN** a caller requests one of the paths without the correct token, or no token is configured
- **THEN** the status, headers and body are those of an unknown path

#### Scenario: Another method or a similar path
- **WHEN** a caller without the correct token uses another method, or adds a slash to the path
- **THEN** the reply does not show that the path exists

#### Scenario: Token file cannot be used
- **WHEN** the configured file is missing, not readable or its token is too short
- **THEN** the service does not start and names the setting, but not the token

#### Scenario: Monitoring token on another route
- **WHEN** a caller sends the monitoring token to an agent or operator route
- **THEN** the token has no effect

### Requirement: Readiness proves that the broker can decide
The broker MUST report ready only after a real database commit on the connection that its decisions use, with enough free storage. When the PVE policy grants an operation, it MUST also prove that the certificate authority key and the temporary directory can be used. The check MUST NOT sign a lease, issue a certificate, send a notification or change a request. It MUST end in a bounded time. The reply MUST NOT contain a path, error text or key material.

#### Scenario: Broker can decide
- **WHEN** all checks pass
- **THEN** the reply has status 200

#### Scenario: Database does not accept a commit
- **WHEN** the database is read-only, full or locked by another writer
- **THEN** the reply has status 503 and a fixed code for the cause, within the time limit

#### Scenario: Storage is almost full
- **WHEN** a small commit still succeeds but the free storage is below the limit
- **THEN** the reply has status 503 and names the storage check

#### Scenario: Certificate key is missing or cannot be used
- **WHEN** the PVE policy grants an operation and the key is not configured, missing, encrypted or damaged
- **THEN** the reply has status 503 and names the key check

#### Scenario: Policy grants no PVE operation
- **WHEN** the PVE policy grants no operation and no certificate key is configured
- **THEN** a missing key does not make the broker not ready

#### Scenario: Cause is corrected
- **WHEN** the deployer corrects the cause of a failed check
- **THEN** the broker reports ready again without a restart, unless the correction changes its configuration

#### Scenario: Many calls at the same time
- **WHEN** callers with the token send many requests at the same time
- **THEN** the broker runs one check, and the callers share its result

### Requirement: Metrics contain no request data
Each metric label MUST come from a fixed list. Metrics MUST NOT contain a request identifier, reason, target, identity, address or other text from a caller. The total of each audit event name MUST commit with its audit row, and MUST survive a restart and a deletion of old rows. Each event name in the source MUST be in the metrics.

#### Scenario: Request has marker text
- **WHEN** the reason, identity, target and address of a request contain marker text
- **THEN** no part of that text is in the metrics

#### Scenario: Decision rolls back
- **WHEN** the transaction of an audit event rolls back
- **THEN** the total of that event does not change

#### Scenario: Unknown path or method
- **WHEN** a caller uses paths or methods that the broker does not know
- **THEN** they count under one fixed label, and the number of metric lines does not grow

#### Scenario: Database does not answer
- **WHEN** the database cannot be read
- **THEN** the metrics still show the failed readiness check and the HTTP replies

### Requirement: Health and monitoring do not change authority
A readiness result, a monitoring system or an alert MUST NOT change the reply of `/health`. Only the closed state of the service changes it. A failed readiness check, a missing monitoring system or an alert MUST NOT approve, refuse, extend or repeat a request.

#### Scenario: Broker is not ready
- **WHEN** a readiness check fails, the service is not closed, and an agent or operator calls the broker
- **THEN** each route decides with its own checks, and `/health` gives its usual reply

### Requirement: Sample alerts match the metrics
The product MUST supply sample alert rules, each with a first response. Each metric and label value in the rules MUST exist in the broker.

#### Scenario: Metric gets another name
- **WHEN** a change renames a metric or an event that a rule uses
- **THEN** a test fails until the rule is changed too
