# pve-execution Specification

## Purpose
Preserve the existing PVE approval-to-dispatch security contract while moving
its reusable implementation into a standalone source owner.

## Requirements

### Requirement: PVE operations remain a closed set
The PVE provider MUST support only policy-allowed container start, stop, reboot, shutdown, snapshot and broker-snapshot pruning. Broker and dispatcher MUST enforce the same versioned target policy. Destruction, arbitrary shell, arbitrary command arguments and unknown actions MUST remain ungrantable.

#### Scenario: Policy names an unknown action
- **WHEN** a policy grants an action outside the supported set
- **THEN** policy loading fails rather than accepting an extension or silently ignoring it

#### Scenario: A target has no grant
- **WHEN** a known operation is requested for a target not granted for that action
- **THEN** broker and dispatcher each refuse the operation

### Requirement: Extraction preserves PVE wire compatibility
The product MUST preserve existing canonical request digests, signed lease fields, policy schema, certificate restrictions, dispatcher input and output contracts during the parity stage. Deployment identifiers MUST be explicit configuration rather than private or permissive defaults.

#### Scenario: Portable foundation uses synthetic configuration
- **WHEN** the extracted code receives the same synthetic PVE request and policy as the retained implementation
- **THEN** canonical payloads and authorization decisions match, excluding intentionally random identifiers and key material

### Requirement: Certificate authority does not delegate shell authority
Certificates MUST be short-lived, bound to the requesting key, source-restricted and constrained to a fixed typed dispatcher and principal. They MUST disable PTY, forwarding and user startup scripts. Callers MUST NOT override those certificate restrictions.

#### Scenario: Caller supplies a principal override
- **WHEN** a request attempts to replace the executor principal or force-command
- **THEN** the broker refuses it or ignores it without issuing less restricted authority

### Requirement: Dispatch claims are durable and exclusive
The dispatcher MUST atomically claim authorization before executing fixed command arguments. Concurrent requests and replay after restart MUST NOT execute twice. A node that does not host the target MUST report that fact without claiming authorization so a worker can try the next configured node.

#### Scenario: Two workers dispatch concurrently
- **WHEN** two workers present the same authorization on the target's node
- **THEN** at most one dispatcher invokes the underlying operation

#### Scenario: Wrong node precedes the target node
- **WHEN** the first configured node does not host the approved target
- **THEN** it returns the non-hosting outcome without consuming authorization, allowing dispatch to the correct node

### Requirement: Snapshot pruning remains policy bounded
Pruning MUST remove only broker-owned snapshots older than the retention in the current policy. The operator's approval display MUST state that retention. Pruning MUST NOT accept a caller-supplied retention or remove unrelated snapshots.

#### Scenario: Unrelated snapshot is old
- **WHEN** pruning encounters an old snapshot not owned by the broker
- **THEN** the snapshot is retained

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

Before it starts SSH for one of several targets, the worker MUST test if the target accepts a TCP connection on the SSH port of that target, which is the port that its entry names or else the configured port, and MUST skip a target only when this test failed. It MUST NOT start SSH for a skipped target in the same request. The tests MUST have a total time limit that leaves time to use the certificate. After SSH started for a target, only the non-hosting reply of the dispatcher permits another target.

#### Scenario: First node is offline
- **WHEN** the first of two configured nodes accepts no TCP connection
- **THEN** the worker starts SSH only for the second node and reports the result of that node

#### Scenario: Offline node can have the target
- **WHEN** at least one node was skipped and each other node said that it does not have the target
- **THEN** the worker reports `uncertain` and not `TARGET_NOT_FOUND`, and the local result says that no node started the operation

#### Scenario: Connection is lost after the test
- **WHEN** a node accepted the TCP connection and SSH then ends without a valid dispatcher reply
- **THEN** the worker reports `uncertain` and starts SSH for no other node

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

### Requirement: The worker deletes only unused private keys
The worker MUST delete a private key that no input names, and a temporary file of a request, when the file is at least one day old. It MUST delete only regular files with a name that the product generates, inside the state directory. When an input is unreadable or names no valid key, it MUST delete none of these files. A failed deletion MUST NOT stop the worker.

#### Scenario: Bridge stopped before the input
- **WHEN** a key is one day old and no input names it
- **THEN** the worker deletes the key

#### Scenario: Input is unreadable
- **WHEN** a key is one day old and one input cannot be read
- **THEN** the key stays, and the worker logs a warning

### Requirement: The bridge checks the key of a new request
The bridge MUST compare the SSH key fingerprint in the create reply with its own key before it gives the approval link to anyone. If the fingerprint is different or missing, it MUST NOT return the link or write an input for the worker, and it MUST try to cancel the request. After a lost create reply, the bridge MUST NOT say that no request exists unless it knows this.

#### Scenario: Fingerprint differs
- **WHEN** the create reply contains the fingerprint of another key
- **THEN** the caller gets an error without a link, and the bridge tries to cancel the request

#### Scenario: Repeated call is refused
- **WHEN** the first create reply is lost and the repeated call is refused
- **THEN** the outcome is unknown and not refused
