## Context

The certificate that the broker issues carries a fixed principal, `pve-ai-ops`, and a fixed forced command, `/usr/local/libexec/pve-typed-dispatcher`. The dispatcher needs four path arguments, and a forced command supplies none. Each deployer therefore needs a wrapper that the product does not describe.

The bridge is a library. A harness normally starts one stdio MCP server for each agent session, so the memory cost grows with the number of sessions.

## Goals / Non-Goals

**Goals:**

- A node installs the dispatcher without a web framework or a WebAuthn library.
- The sample node files keep each control that the certificate, sshd, sudo and the dispatcher supply today.
- Many agent sessions on one host share one MCP server process.

**Non-Goals:**

- Change the wire contract, or make the principal or the forced-command path configurable.
- Give each agent session its own broker identity.
- Expose the MCP server to a network.

## Decisions

### 1. Small base installation, with extras for the server and for MCP

An extra can only add dependencies. The base must therefore be the smallest set, and that is what the dispatcher needs: `cryptography`. The approval service moves to `server`. A separate `dispatcher` extra would be empty, so it is not added.

The project does not publish to a package index, so an install by name can fetch a package from somebody else. The documentation always gives pip the wheel file, with the extra after the file name.

Alternative: a second distribution for the node. It would need its own version, release and compatibility matrix for the same wire contract.

### 2. Install the node part in its own virtual environment

The guide uses the system Python 3.11 or newer to create the virtual environment `/usr/local/lib/privilege-broker`, and installs the verified wheel there. The directory belongs to root, and the dispatcher account cannot write to it. The system Python packages do not change, so an operating-system upgrade and the dispatcher do not compete for one `cryptography` version.

### 3. The forced command is a fixed wrapper

`/usr/local/libexec/pve-typed-dispatcher` is a root-owned script. It clears the environment, and then replaces itself with the dispatcher command and four fixed paths. It takes no argument and does not read `SSH_ORIGINAL_COMMAND`. The certificate and the sshd configuration both name this path, so a missing option in one of them does not give a shell.

### 4. sudo repeats the target scope

The sample sudo rules have one line for each granted action and container. They contain no wildcard for the container. A snapshot rule also pins the broker snapshot-name format. A defect in the dispatcher then cannot reach a container that the policy does not grant. This repeats the policy, so a policy change needs a matching sudo change. If the policy permits more than sudo, sudo refuses the difference. If sudo permits more than the policy, the dispatcher refuses it, but the second limit is weaker.

### 5. One loopback HTTP instance for many sessions

Measured on Linux with Python 3.12 and the MCP Python SDK 2.4.1, after `initialize`, `tools/list` and one tool call. The prototypes import the approval bridge.

| Shape | RSS | Proportional set size | 60 sessions, by proportional set size |
| --- | --- | --- | --- |
| Full stdio server for each session | 79 MiB | 61 MiB | about 3.6 GiB |
| One HTTP instance, 60 open client connections | 74 MiB | 55 MiB | 55 MiB |
| Light stdio relay for each session, plus the HTTP instance | 16 MiB each | 8 MiB each | about 0.5 GiB |

The HTTP instance is the default. It uses the streamable HTTP transport without server-side sessions, because both tools are single calls and a restart must not break a client. The same command supports stdio for a host with one agent. The relay is not shipped: it adds a process for each session and a second protocol implementation, and it only helps a client that cannot use HTTP.

The HTTP instance also improves separation. It can run under the worker's account, which owns the mTLS key, the ephemeral keys and the state directory. The agent account then holds only the bearer token.

### 6. Loopback is not authentication

Another local account, or a web page in a local browser, can reach a loopback port. The HTTP mode therefore needs a bearer token from a file with owner-only access, compares it in constant time, and checks the `Host` and `Origin` headers. It refuses to bind to an address that is not loopback. A missing or readable token file stops the start. Stdio needs no token, because the parent process owns the pipe.

The token only permits a request. It gives no approval authority.

### 7. The MCP client has no part in approval

An MCP client can show a dialog, or accept a tool call automatically. Neither proves that the operator saw the operation. The server does not use elicitation and offers no tool that approves, denies or fetches a lease. It returns the approval URL, and only a passkey assertion at the broker approves the request.

### 8. An uncertain request is reported as uncertain

When the broker is unavailable during creation, the request may already exist. The tool then says that the outcome is unknown and that the call must not be repeated before the operator checks the pending requests. A broker refusal is reported with its reason. All other failures give a general message, so that local paths and key material do not reach the agent.

## Risks / Trade-offs

- A direct install of the service without the extra fails after the upgrade. The import of the service module names the extra and the install documentation. A missing `uvicorn` command has the same cause, and the configuration page says so. The release notes name the extra, and the change is marked as breaking.
- All sessions on one instance share one broker identity, one requester name and one rate limit. The broker cannot tell them apart. The documentation states this. Separate instances with separate certificates give separate identities.
- A client that keeps the token in its configuration can expose it to other processes of the same account. The token cannot approve, and the operator still sees each request.
- The sample files become defaults for some deployers. They are reviewed as code, and a test runs them.

## Migration Plan

1. Merge the packaging change. The image keeps its behaviour because its build installs `server`.
2. A deployer installs the node part next to an existing dispatcher, and then replaces the wrapper on one node. The claim database format does not change, so the new command must use the existing database. An empty database would lose the replay record of a lease that is still valid.
3. To go back, restore the previous wrapper with the same database.
4. The MCP server is a new interface. Stop it to go back; the bridge library stays available.

Each deployment needs its own authorization.

## Open Questions

None.
