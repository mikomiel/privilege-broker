## ADDED Requirements

### Requirement: The server only requests and reports
The MCP server MUST offer exactly the tools `pve_mutation_request` and `pve_mutation_status`. It MUST NOT offer a tool that approves, denies, dispatches, or returns a lease, a certificate or a key. The requester name and the broker identity MUST come from the server configuration, not from the client.

#### Scenario: Agent requests an operation
- **WHEN** an agent calls `pve_mutation_request` with a supported action, a container and a reason
- **THEN** the tool returns the request ID, the `pending` status, the expiry time and the approval URL, and no operation runs

#### Scenario: Client sends an identity
- **WHEN** a client reports a name or adds an identity argument
- **THEN** the broker request does not contain that value

### Requirement: Client consent is not approval
Only a passkey assertion at the broker MUST approve a request. The server MUST NOT ask the client for approval, and it MUST NOT treat a client dialog, an accepted tool call or a chat reply as approval.

#### Scenario: Client accepts the tool call
- **WHEN** a user or an automatic rule in the MCP client accepts the tool call
- **THEN** the request stays pending until the operator approves it with a passkey or it ends

### Requirement: The shared instance authenticates local callers
The HTTP mode MUST bind only to a loopback address. It MUST require a bearer token from a file that only its owner can read, and it MUST check the `Host` and `Origin` headers. It MUST NOT accept the token as a command argument, print it or log it.

#### Scenario: Token is missing or wrong
- **WHEN** a local process calls the HTTP endpoint without the correct token
- **THEN** the server refuses the call before a tool runs

#### Scenario: Token file is readable by others
- **WHEN** the token file is missing, empty, too short, or readable by the group or by others
- **THEN** the server does not start

#### Scenario: Listener is not local
- **WHEN** the configuration names an address that is not loopback
- **THEN** the server does not start

#### Scenario: Browser page calls the endpoint
- **WHEN** a request carries a foreign `Host` or `Origin` header
- **THEN** the server refuses it

### Requirement: Failures do not invite a blind retry
A broker refusal MUST be reported with its reason. When the server cannot know if the broker created the request, the result MUST say that the outcome is unknown and that the call must not be repeated before the operator checks the pending requests. Any other failure MUST give a general message without local paths, key material or upstream details.

#### Scenario: Broker does not answer a create call
- **WHEN** the connection fails after the server sent a create request
- **THEN** the tool reports an unknown outcome and does not send the request again

#### Scenario: Policy refuses the container
- **WHEN** the broker refuses the action for the container
- **THEN** the tool returns the refusal, and no local request state remains
