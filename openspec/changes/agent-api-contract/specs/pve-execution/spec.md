## ADDED Requirements

### Requirement: A PVE result is a claim of the worker
The broker MUST accept a result only from the original identity and source, and only after the certificate was fetched. The result MUST contain only a state from a closed list and a short code. A status reply MUST mark it with `verified: false`. A page MUST say in words that the worker reported it and that it is not verified. The broker MUST NOT use a result to give, renew, repeat or refuse authority. No MCP tool MUST be able to send a result.

#### Scenario: Worker reports success
- **WHEN** the worker reports `succeeded` after it fetched the certificate
- **THEN** the status reply has this state and `execution_report` with `verified: false`, and the page says that the worker reported it and that it is not verified

#### Scenario: Certificate was not fetched
- **WHEN** a caller reports a result for a request whose certificate was not fetched
- **THEN** the broker refuses the report and stores nothing

#### Scenario: Another caller reports
- **WHEN** another identity or source reports a result
- **THEN** the broker refuses it and stores nothing

#### Scenario: Result after a failure
- **WHEN** the worker reports `failed`, `refused` or `uncertain`
- **THEN** no second certificate is issued, and a new operation needs a new approval

### Requirement: A missing report is visible
After the certificate was fetched and before a report, the broker MUST show `awaiting_report`. It MUST NOT show that the operation runs, ran or did not run. A worker MUST be able to say with its certificate request that it will report. A missing statement MUST NOT stop the certificate.

#### Scenario: Worker does not report
- **WHEN** an older worker fetches the certificate and never reports
- **THEN** the operation works as before, the state stays `awaiting_report`, and the status asks for no further call

#### Scenario: Report is late
- **WHEN** a valid report arrives after a long time and the request still exists
- **THEN** the broker stores it

### Requirement: Different reports make the outcome uncertain
The same report again MUST succeed without a change. If a report differs from the stored one, the broker MUST store the state `uncertain` and an audit event with both reports before it refuses the call. A later report MUST NOT change this state.

#### Scenario: Reply to a report is lost
- **WHEN** the worker sends the same report again
- **THEN** the call succeeds, and only one audit event exists

#### Scenario: Reports differ
- **WHEN** `failed` is reported after `succeeded`
- **THEN** the state is `uncertain` also after a restart, and the reply is a conflict

#### Scenario: Two reports at the same time
- **WHEN** two processes get two different reports at the same time
- **THEN** the state is `uncertain`

### Requirement: The worker reports no unclear result as clear
The worker MUST report `succeeded`, `failed` or `refused` only with a valid dispatcher reply that proves it, or when each configured node said that it does not have the target. In every other case after an approval, it MUST report `uncertain`. The delivery of a report MUST NOT start, repeat or delay an operation, except for a bounded number of calls between two polls.

#### Scenario: Exit status without a dispatcher reply
- **WHEN** the SSH command returns 0 but its output is not a valid dispatcher reply for this lease
- **THEN** the worker reports `uncertain`

#### Scenario: Dispatcher refuses
- **WHEN** the dispatcher refuses the request before it starts the command
- **THEN** the worker reports `refused`

#### Scenario: Worker stops before the report
- **WHEN** the worker stops after it wrote the local result
- **THEN** it sends the same report after the restart and does not repeat the operation

#### Scenario: Broker does not know the route
- **WHEN** a new worker reports to an older broker
- **THEN** the local result stays available, and the worker stops the delivery at its time limit

#### Scenario: Older worker reads the state directory
- **WHEN** an older worker starts with reports that were not delivered
- **THEN** it does not process them as requests

### Requirement: The bridge checks the key of a new request
The bridge MUST compare the SSH key fingerprint in the create reply with its own key before it gives the approval link to anyone. If the fingerprint is different or missing, it MUST NOT return the link or write an input for the worker, and it MUST try to cancel the request. After a lost create reply, the bridge MUST NOT say that no request exists unless it knows this.

#### Scenario: Fingerprint differs
- **WHEN** the create reply contains the fingerprint of another key
- **THEN** the caller gets an error without a link, and the bridge tries to cancel the request

#### Scenario: Repeated call is refused
- **WHEN** the first create reply is lost and the repeated call is refused
- **THEN** the outcome is unknown and not refused
