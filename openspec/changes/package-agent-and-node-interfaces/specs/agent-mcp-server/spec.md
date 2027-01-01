## ADDED Requirements

### Requirement: The server only requests and reports
The MCP server MUST offer exactly the tools `pve_mutation_request` and `pve_mutation_status`. It MUST NOT offer a tool that approves, denies, dispatches, or returns a lease, a certificate or a key. The requester name and the broker identity MUST come from the configuration of the bridge command, not from the client or the frame.

#### Scenario: Agent requests an operation
- **WHEN** an agent calls `pve_mutation_request` with a supported action, a container and a reason
- **THEN** the tool returns the request ID, the `pending` status, the expiry time and the approval URL, and no operation runs

#### Scenario: Client sends an identity
- **WHEN** a client reports a name or adds an identity argument
- **THEN** the broker request does not contain that value

### Requirement: The tools describe their effect
Both tools MUST set `readOnlyHint`, `destructiveHint` and `idempotentHint`. `pve_mutation_request` is not read-only, not idempotent and destructive, because an approved operation can stop a container. `pve_mutation_status` is read-only, idempotent and not destructive.

#### Scenario: Client lists the tools
- **WHEN** a client calls `tools/list`
- **THEN** each tool shows these hints

### Requirement: Client consent is not approval
Only a passkey assertion at the broker MUST approve a request. The server MUST NOT ask the client for approval, and it MUST NOT treat a client dialog, an accepted tool call or a chat reply as approval.

#### Scenario: Client accepts the tool call
- **WHEN** a user or an automatic rule in the MCP client accepts the tool call
- **THEN** the request stays pending until the operator approves it with a passkey or it ends

### Requirement: The server is local and holds no broker credential
The server MUST use only stdio for MCP and MUST NOT open a network listener. It MUST NOT read a broker credential, an ephemeral key or the worker state.

#### Scenario: Agent account is separate
- **WHEN** the configured command runs under the worker account
- **THEN** both tools work, and the agent account cannot read the broker credential, the ephemeral keys or the state files

### Requirement: The command is fixed
The server MUST start only the argument list from its configuration, with an absolute path as the first item and without a shell. Data from the client MUST go to the command only in the frame on stdin. The sample wrapper MUST ignore arguments, the original SSH command and the caller's environment.

#### Scenario: Reason contains shell text
- **WHEN** a reason contains quotes, a command substitution or an option
- **THEN** the argument list does not change, and the reason arrives as frame data

#### Scenario: Caller asks the remote host for another command
- **WHEN** a holder of the SSH key asks for a shell, another command or forwarding
- **THEN** only the bridge command starts, and it refuses input that is not a valid frame

### Requirement: Both sides check the frame
The server and the bridge command MUST accept only one JSON object with the known version and exactly the known members and types. A request frame MAY also have the optional member `mcp_server_version`. They MUST refuse duplicate names, names with different letter case, trailing data and data over the size limit. The bridge command MUST validate the frame and its arguments before it reads a credential or contacts the broker. Both implementations MUST pass the same test vectors.

#### Scenario: Untrusted sender
- **WHEN** a frame over SSH has an unknown argument, a wrong type or a requester name
- **THEN** the command refuses it, and the broker receives no request

#### Scenario: Reply belongs to another call
- **WHEN** a reply has a different ID
- **THEN** the server does not use its content

#### Scenario: Reply names another approval page
- **WHEN** the approval URL in a create reply is not the configured public URL with the path for the request ID
- **THEN** the server does not return that URL, and it reports an unknown outcome

### Requirement: The version of the server is information only
The server MUST send `mcp_server_version` only with a create call. The bridge command MUST take a bad value as `unknown`, MUST NOT refuse a frame because of this value and MUST NOT use it for a decision.

#### Scenario: Version of the server is not usable
- **WHEN** a request frame is valid except that `mcp_server_version` has a bad value
- **THEN** the command handles the request and takes the version as `unknown`

### Requirement: An older bridge command gets one further start
An older bridge command refuses `mcp_server_version` with exactly `the frame members are not valid`, before it reads a credential or contacts the broker, so no request exists. Only after this refusal of a frame with the member, the server MUST start the command once more without it. It MUST NOT send the member again until it restarts. This start is not a repeat of a create call.

#### Scenario: Older bridge command refuses the version
- **WHEN** the command refuses a create frame with `mcp_server_version` with exactly `the frame members are not valid`
- **THEN** the server starts the command once more without the member and returns the result of that start

### Requirement: Text from the command is visible data
The server MUST replace each control or invisible character in text from the command with its code point before the text reaches the client. It MUST show a refusal message as one line with a label that names it as the reason from the broker side. In the `stdout` and `stderr` members of a status result, the line feed and the tab MUST stay unchanged.

#### Scenario: Refusal contains hidden text
- **WHEN** a refusal message contains a line break, an escape sequence or a zero-width character
- **THEN** the tool returns one labelled line that shows the code point of each such character

#### Scenario: Result contains command output
- **WHEN** a status result contains `stdout` with several lines and an escape sequence
- **THEN** the lines stay, and the escape character is replaced with its code point

### Requirement: A command call is bounded
The server MUST limit the run time and the output of the command. It MUST NOT return stderr, the exit status or a local path to the client.

#### Scenario: Command writes an error with a path
- **WHEN** the command fails and writes a local path to stderr
- **THEN** the tool result contains only a fixed text

### Requirement: Failures do not invite a blind retry
A broker refusal MUST be reported with its reason. After the command starts for a create call, every result other than a valid success or refusal MUST be reported as unknown, never as failed. The text MUST say that the request may exist and that the call must not be repeated before the operator checks the pending requests. The server and the bridge command MUST NOT repeat a create call. Any other failure MUST give a general message without local paths, key material or upstream details.

Each failure that the server reports MUST be an error result (`isError` true) with the text for people and, in `structuredContent`, the member `outcome`. The text and the outcome of a failure MUST be defined together.

| `outcome` | Create call | Status call |
|---|---|---|
| `refused` | The bridge command or the broker refused the call, and no request was created | The bridge command refused the status call |
| `not_sent` | No request was created: the server did not accept the arguments or could not build the frame, the command did not start, or another call runs | The same causes: the status call was not sent |
| `uncertain` | The request may exist. The client MUST NOT repeat the call | The state of the request was not read. The client MAY ask again |

A status call changes nothing at the broker, and no outcome of it says whether the request exists. A recovered panic MUST be `uncertain`. Arguments that the MCP library refuses, against the input schema or when it decodes them, do not reach the server code: the library returns an error result with its own text and no `outcome`, and nothing is sent. A successful result has no `outcome` member.

#### Scenario: Agent reads the outcome
- **WHEN** a create call fails after the command started, without a valid refusal
- **THEN** the error result has `outcome` with the value `uncertain`

#### Scenario: Command does not start
- **WHEN** the configured command cannot start, or another call runs
- **THEN** the error result has `outcome` with the value `not_sent`

#### Scenario: Broker does not answer a create call
- **WHEN** the connection fails after the bridge command sent a create request
- **THEN** the tool reports an unknown outcome, and the request is not sent again

#### Scenario: Command stops during a create call
- **WHEN** the command reaches the time limit, is killed, or loses the SSH connection
- **THEN** the tool reports an unknown outcome, and the server does not start the command again

#### Scenario: Client cancels a create call
- **WHEN** the client cancels the tool call after the command started
- **THEN** the server lets the command end or reach its time limit

#### Scenario: Status cannot be read
- **WHEN** the command fails during a status call
- **THEN** the tool says that the status could not be read and that the agent can ask again

#### Scenario: Policy refuses the container
- **WHEN** the broker refuses the action for the container
- **THEN** the tool returns the refusal, and no local request state remains
