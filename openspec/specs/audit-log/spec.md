# audit-log Specification

## Purpose

Keep a durable record of requests, decisions and identity changes that a deployer can limit, export and verify, and make each unknown outcome visible until an operator closes it.

## Requirements

### Requirement: Expiry is stored without a reader
The broker MUST store the expiry of a request of each provider soon after its deadline, also when nobody reads the request, with exactly one audit event. An approval that was not picked up MUST have its own event name. Each decision MUST still check its own deadline and MUST NOT depend on the stored expiry.

#### Scenario: Nobody reads a request
- **WHEN** a pending request passes its deadline and nobody reads it
- **THEN** the broker stores that it expired and writes one audit event

#### Scenario: Approval is not picked up
- **WHEN** an approved request passes its pickup deadline and nobody picked it up
- **THEN** the audit event has the name for an approval that was not picked up

#### Scenario: Read at the same time
- **WHEN** a read and the maintenance task find the same expired request
- **THEN** only one of them stores the expiry and writes the event

#### Scenario: Maintenance does not run
- **WHEN** the maintenance task fails or does not run
- **THEN** the broker refuses a late decision or pickup as before, and the service continues

#### Scenario: Upgrade with old requests
- **WHEN** the broker starts for the first time with this function and old requests are past their deadline
- **THEN** it stores their expiry with one event for all of them

### Requirement: Retention deletes only what the deployer permits
Without a retention setting, the broker MUST NOT delete a PVE request or an audit row. A value below the minimum MUST stop the start. The broker MUST NOT delete an audit row while its request exists or while the next audit row is not older than the limit. It MUST NOT delete an identity event or a request with an open unknown outcome. A deletion MUST write an audit event.

#### Scenario: Upgrade without a setting
- **WHEN** a deployer upgrades and sets no retention
- **THEN** all PVE requests and audit rows stay

#### Scenario: Row of an existing request
- **WHEN** an audit row is older than the limit but its request still exists
- **THEN** the row stays

#### Scenario: Identity event
- **WHEN** an event that changed who can approve is older than the limit
- **THEN** the row stays

#### Scenario: Refused sign-in
- **WHEN** the audit row of a refused sign-in is older than the limit
- **THEN** the broker deletes it, although it belongs to no request

#### Scenario: Newest audit row
- **WHEN** the newest audit row is older than the limit
- **THEN** the row stays

#### Scenario: Next row is not old enough
- **WHEN** an audit row is older than the limit but the next row is not
- **THEN** the row stays, so an export that runs more often than the limit can continue

### Requirement: Audit rows can be exported to a copy
The product MUST supply a host command that writes new audit rows to new files and gives each file its final name only when it is complete. The command MUST NOT write to the database. It MUST record and report rows that were deleted before they were exported. It MUST refuse to continue a copy with a database that has another history.

#### Scenario: Export stops early
- **WHEN** the export stops before it is complete
- **THEN** no incomplete file has a final name, and the next run exports the rows after the last complete file

#### Scenario: Rows were deleted before the export
- **WHEN** rows between the last exported row and the oldest remaining row are missing
- **THEN** the command exports the other rows, records the missing range and returns a special status, and the next run does not report that range again

#### Scenario: First export
- **WHEN** the directory contains no exported file
- **THEN** the export starts at ID 1 and reports the rows that were deleted before it

#### Scenario: Newest rows were deleted before the export
- **WHEN** the newest rows were deleted before they were exported
- **THEN** the command returns a special status until a file with a newer row records the missing range

#### Scenario: Database was restored from a backup
- **WHEN** the last exported rows differ from the database, or none of them is in it
- **THEN** the command writes nothing and tells the deployer to keep the directory and to start a new one

### Requirement: A copy can prove a change of the audit log
The product MUST supply a host command that compares an exported copy with the database. It MUST report a row that differs, a missing identity event of any age, each missing row that is younger than the minimum audit retention, and a damaged or missing file. The documentation MUST state that only a copy that the broker host cannot change is evidence.

#### Scenario: Row was changed
- **WHEN** a row in the database differs from the copy
- **THEN** the command reports its ID and returns a status for a finding

#### Scenario: Old row was deleted by retention
- **WHEN** a missing row is older than the minimum audit retention and is not an identity event
- **THEN** the command does not report it

#### Scenario: File of the copy is damaged
- **WHEN** a file is incomplete, changed or missing from the sequence
- **THEN** the command reports the file and does not treat its rows as proved

### Requirement: An unknown outcome is reported once and closed by an operator
The broker MUST write one audit event when the outcome of an execution becomes unknown. A signed-in operator MUST be able to mark the case as checked. This MUST NOT give authority, start or repeat an operation, or change a reported result.

#### Scenario: Executor sends no result
- **WHEN** an executor claimed a request and its grant ended without a result
- **THEN** the broker writes one event, also after later maintenance runs

#### Scenario: Announced report does not arrive
- **WHEN** a PVE worker announced a report and none arrived in the permitted time
- **THEN** the broker writes one event, and retention keeps the request until an operator checks the case

#### Scenario: Worker does not announce a report
- **WHEN** a PVE worker fetched a certificate without the announcement and sends no result
- **THEN** the broker opens no case, and retention can delete the request after its limit

#### Scenario: Operator checks a case
- **WHEN** a signed-in operator marks a case as checked
- **THEN** the broker stores who and when, and the request cannot run again

#### Scenario: Caller without a session
- **WHEN** a caller without an operator session, or from another origin, marks a case as checked
- **THEN** the broker refuses it and the case stays open

#### Scenario: Result arrives late
- **WHEN** a valid result arrives after the case was opened or checked
- **THEN** the broker stores the result as before, and an open case stays open
