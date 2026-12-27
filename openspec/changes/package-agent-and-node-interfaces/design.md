## Context

The certificate that the broker issues carries a fixed principal, `pve-ai-ops`, and a fixed forced command, `/usr/local/libexec/pve-typed-dispatcher`. The dispatcher needs four path arguments, and a forced command supplies none. Each deployer therefore needs a wrapper that the product does not describe.

The bridge is a library. A harness normally starts one stdio MCP server for each agent session, so the memory cost grows with the number of sessions.

## Goals / Non-Goals

**Goals:**

- A node installs the dispatcher without a web framework or a WebAuthn library.
- The sample node files keep each control that the certificate, sshd, sudo and the dispatcher supply today.
- An MCP server for each agent session costs a few MiB, and needs no port and no token.
- The code that holds the broker credentials exists once.

**Non-Goals:**

- Change the wire contract, or make the principal or the forced-command path configurable.
- Give each agent session its own broker identity.
- Expose the MCP server to a network.

## Decisions

### 1. Small base installation, with an extra for the server

An extra can only add dependencies. The base must therefore be the smallest set, and that is what the dispatcher needs: `cryptography`. The approval service moves to `server`. A separate `dispatcher` extra would be empty, so it is not added.

The project does not publish to a package index, so an install by name can fetch a package from somebody else. The documentation always gives pip the wheel file, with the extra after the file name.

Alternative: a second distribution for the node. It would need its own version, release and compatibility matrix for the same wire contract.

### 2. Install the node part in its own virtual environment

The guide uses the system Python 3.11 or newer to create the virtual environment `/usr/local/lib/privilege-broker`, and installs the verified wheel there. The directory belongs to root, and the dispatcher account cannot write to it. The system Python packages do not change, so an operating-system upgrade and the dispatcher do not compete for one `cryptography` version.

### 3. The forced command is a fixed wrapper

`/usr/local/libexec/pve-typed-dispatcher` is a root-owned script. It clears the environment, and then replaces itself with the dispatcher command and four fixed paths. It takes no argument and does not read `SSH_ORIGINAL_COMMAND`. The certificate and the sshd configuration both name this path, so a missing option in one of them does not give a shell.

### 4. sudo repeats the target scope

The sample sudo rules have one line for each granted action and container. They contain no wildcard for the container. A snapshot rule also pins the broker snapshot-name format. A defect in the dispatcher then cannot reach a container that the policy does not grant. This repeats the policy, so a policy change needs a matching sudo change. If the policy permits more than sudo, sudo refuses the difference. If sudo permits more than the policy, the dispatcher refuses it, but the second limit is weaker.

### 5. A thin Go server and one bridge in Python

The Go server speaks MCP over stdio and nothing else. For each tool call it starts one configured command, writes one JSON frame to its stdin and reads one frame from its stdout. The command is `privilege-broker-bridge`, a new entry point of the wheel on top of the existing bridge library. A host with the worker already has the wheel.

The bridge keeps the mTLS client, the ephemeral key, the input file for the worker, and the cleanup. The Go server has none of them, and has no broker credential.

| Shape | Memory | Source |
| --- | --- | --- |
| Python stdio server for each session | 61 MiB proportional set size | measured: Python 3.12, MCP Python SDK 2.4.1 |
| One shared Python HTTP instance, 60 clients | 55 MiB proportional set size in total | measured, same setup |
| Go stdio server for each session | about 3 MiB proportional set size with 10 idle servers; 9 MiB for one server, 13 MiB after 50 calls | measured: the finished server, Go 1.27.5, Go SDK 1.9.1, after `tools/list` |
| Bridge command, only during a call | 30 MiB resident, 0.04 s to start | measured: Python 3.15, import only, without a broker call |

At 60 idle sessions the Go servers need about 0.2 GiB, and the Python stdio servers about 3.6 GiB. After many calls a Go server keeps some MiB more.

Rejected alternatives:

- **The complete bridge in Go.** It needs a second mTLS client, OpenSSH key writer, input-file writer and failure cleanup. Two implementations of one trust boundary can become different, and each security fix is then needed twice.
- **One shared HTTP instance.** It uses the least memory with many sessions. It needs a port, a bearer token in each client configuration, `Host` and `Origin` checks, and a service. Its other advantage, a separate account, is also available through decision 6.
- **The Python server with stdio.** Its memory grows by about 60 MiB for each session.

### 6. The configured command is the account and host boundary

The command is a JSON list of strings in the server configuration. The first item is an absolute path. No shell reads it, and no tool argument, client name or frame value becomes part of it. All request data goes through stdin.

This gives three placements with one code path:

- **Same account:** the list names `privilege-broker-bridge`. This is the simplest form, and the agent account can then read the broker credential and the ephemeral keys.
- **Separate account:** the list calls `sudo -n -u` for the worker account and one fixed wrapper. The agent account can only request and read status.
- **Other host:** the list calls `ssh` to a host that has the worker. A forced command starts the same wrapper there.

The wrapper is a root-owned script. It takes no argument, clears the environment, sets the fixed configuration and starts the command. It does not read `SSH_ORIGINAL_COMMAND`. The examples contain, in outline:

```text
# sudoers: one caller, one target account, one command, no arguments
agent ALL=(privilege-broker) NOPASSWD: /usr/local/libexec/privilege-broker-bridge ""

# authorized_keys of the worker account, in a root-owned file
restrict,from="192.0.2.10",command="/usr/local/libexec/privilege-broker-bridge" ssh-ed25519 <public key>
```

The SSH example uses a key for this purpose only, `BatchMode`, `StrictHostKeyChecking=yes`, a pinned known-hosts file, no terminal and no forwarding. This key is not the ephemeral key of a request, and the node dispatcher does not accept it.

Everyone who can start the wrapper shares its broker identity, requester name and rate limit. A second wrapper with its own name and certificate separates two callers.

### 7. One frame in each direction

Request, at most 64 KiB:

```json
{"version": 1, "id": "<32 random hex digits>", "operation": "request", "arguments": {"action": "ct.start", "ct_id": 101, "reason": "text"}}
```

The operation `status` has the one argument `request_id`. Reply, at most 1 MiB:

```json
{"version": 1, "id": "<same id>", "outcome": "ok", "result": {}}
```

`outcome` is `ok`, `refused`, `failed` or `unknown`. Only `ok` has `result`. Only `refused` has `message`, with at most 2048 characters. `failed` is allowed only for `status`.

Each side treats the other as untrusted, because SSH can connect different hosts and versions. Both accept only one UTF-8 JSON object with exactly the known members. They refuse duplicate names, names with different letter case, wrong types, trailing data and too much data. The Go standard JSON decoder accepts the first two, so the server needs an explicit check.

A request frame can also have the one optional member `mcp_server_version`, which the server sends only with a create call. It is information for the operator. The bridge command takes a bad value as `unknown`, refuses nothing because of it and decides nothing with it.

The bridge command reads the frame with the size and time limits of the dispatcher input and refuses a device. It validates every argument again before it reads a credential or connects to the broker. An invalid frame with a readable ID gets a `refused` reply. Without a readable ID the command gives no reply.

The server also checks the content of a create result: a canonical request ID, the status `pending`, an integer expiry time, and an approval URL that equals the configured public URL plus the path for this ID. A changed bridge host therefore cannot send the operator to another page. A status result needs a known `status` value. Its other members are data from the worker, and the server keeps their names and types.

Text from the command reaches the model, and the other host is not trusted. The server therefore applies the rule of `privilege_broker/core/text.py`: it replaces each control or invisible character with its code point, for example `⟦U+200B⟧`. Replacement keeps a refusal certain; to refuse the text would turn it into an unknown outcome. A refusal message becomes one line, and the server puts it after a fixed label that names it as the reason from the broker side.

The rule also applies to each text in a status result, including lists. In `stdout` and `stderr` the line feed and the tab stay, because both fields contain command output with lines, and a client can parse the JSON document in `stdout`. The present results contain no other such characters in normal use, so their fields do not change. The tool description says that this text is output and not an instruction.

One file of test vectors holds valid and invalid frames with the expected decision, and texts with the expected replacement. The Unicode tables of Python and Go can have different versions, so the vectors use only characters that both know. The Python and the Go tests read the same file. The key file and the worker input file have one writer, so only Python tests them. The documentation describes both formats as the contract between the bridge and the worker.

The arguments leave room for an optional request key. A later version can add it as one optional argument. An older command refuses the unknown argument before it contacts the broker, so the refusal is certain. This change does not add the key.

### 8. Limits of one command call

The server runs one command at a time. It stops the command after 30 seconds, or when the output passes the limit. The time covers the SSH connection and the 15-second broker timeout. The server logs at most 4 KiB of the command's stderr to its own stderr. The model never receives stderr, the exit status or a local path.

An MCP client can cancel a call. The server does not stop a create command for that reason, because the request can already exist.

### 9. The MCP client has no part in approval

An MCP client can show a dialog, or accept a tool call automatically. Neither proves that the operator saw the operation. The server does not use elicitation and offers no tool that approves, denies or fetches a lease. It returns the approval URL, and only a passkey assertion at the broker approves the request.

### 10. An uncertain request is reported as uncertain

After the command starts for a create call, only a valid `refused` reply proves that no request exists. A timeout, a signal, a lost SSH connection, a non-zero exit, an oversized reply and an invalid reply all give the `unknown` text. The server never uses `failed` for a create call and never repeats a call with an uncertain outcome. The text says that the request may exist, that the call must not be repeated, and that the operator must check the pending requests first.

Only two cases are certain without a reply: the server refused the arguments itself, or the operating system could not start the command. The exit status of `ssh` does not show if the remote command ran, so it is not a certain case.

The server starts the command a second time for one create call in one case only. An older bridge command refuses a frame with `mcp_server_version` with exactly `the frame members are not valid`, before it reads a credential or contacts the broker. No request exists then. The server starts the command once more without the member, and does not send the member again until it restarts.

A command that is stopped after it sent the create call leaves one of these states:

- The broker has no request.
- The broker has a pending request, but the worker has no input file. An approval then runs nothing and ends unused.
- The input file exists, for example because the remote command continued after SSH ended. The request is complete, and an approval runs the operation.

The server cannot tell them apart. In the first two states, a private key without an input file can stay in `keys/`. It has no certificate and gives no access.

A failed status call changes nothing. Its text says that the status could not be read and that the agent can ask again.

The server owns the fixed texts. The bridge command sends an outcome, and a message only for a refusal. That message contains the reason from the broker, or one general sentence for a local configuration error.

### 11. Go is a second language with its own cost

The Go code is a separate module in `mcp-server/`, with the official MCP SDK as its only direct dependency. Version 1.9.1 of that SDK needs Go 1.26 or newer. The wheel does not contain the module.

The cost is permanent: a pinned toolchain, `go vet`, the tests, a vulnerability check, CodeQL for Go, Dependabot for Go modules, and reviewers who read both languages. New releases of the SDK support only maintained Go versions, so the toolchain needs regular updates. The thin server limits this cost: it has no cryptography, no broker protocol and no file format.

A release has one binary for each of Linux amd64, Linux arm64, macOS amd64 and macOS arm64, built without cgo. The Linux binaries are static. The macOS binaries use the system library and have no Apple notarization. The existing release job can attach each `release-*` artifact, write `SHA256SUMS` and attest the files.

Workflow changes are separate pull requests that the operator merges. The first one adds the Go checks before the server code, so that no Go code enters without a check.

## Risks / Trade-offs

- A direct install of the service without the extra fails after the upgrade. The import of the service module names the extra and the install documentation. A missing `uvicorn` command has the same cause, and the configuration page says so. The release notes name the extra, and the change is marked as breaking.
- All callers of one wrapper share one broker identity, one requester name and one rate limit. The broker cannot tell them apart. The documentation states this.
- In the same-account placement, a process of the agent account can read the broker credential and can change the status files. It cannot approve. The documentation recommends the separate account.
- Each call starts a process, and in the remote placement also an SSH connection. The tool text asks the agent to wait at least 5 seconds between status calls.
- The server and the bridge command can have different versions. The frame version and the strict checks stop a mismatch, and a create call then reports a certain refusal or an unknown outcome.
- The sample files become defaults for some deployers. They are reviewed as code, and a test runs them.

## Migration Plan

1. Merge the packaging change. The image keeps its behaviour because its build installs `server`.
2. A deployer installs the node part next to an existing dispatcher, and then replaces the wrapper on one node. The claim database format does not change, so the new command must use the existing database. An empty database would lose the replay record of a lease that is still valid.
3. To go back, restore the previous wrapper with the same database.
4. The MCP server and the bridge command are new interfaces. To go back, remove the server from the client configuration, and remove the wrapper with its sudo or SSH rule. The bridge library stays available.

Each deployment needs its own authorization.

## Open Questions

None.
