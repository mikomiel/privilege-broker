## ADDED Requirements

### Requirement: The node installation excludes the approval service
The base installation MUST contain the target dispatcher and MUST NOT install a web framework, an HTTP server or a WebAuthn library. The approval service MUST be an explicit extra. The dispatcher MUST run on the system Python 3.11 or newer.

#### Scenario: Node installs the released wheel
- **WHEN** a node installs the wheel without an extra in a clean environment
- **THEN** the dispatcher command starts, and the server packages are absent

#### Scenario: Service starts without its extra
- **WHEN** the approval service module is imported in a base installation
- **THEN** the import fails with an error that names the `server` extra and the install documentation, and no partial service runs

### Requirement: The forced command is fixed
The sample forced command MUST start only the typed dispatcher with paths that the deployer fixed. It MUST NOT pass a caller-supplied argument, the original SSH command or the caller's environment to the dispatcher. The dispatcher account MUST NOT be able to change the wrapper, the installed code, the policy or the lease public key.

#### Scenario: Caller asks for a different command
- **WHEN** a holder of a valid certificate asks SSH to run a shell or another command
- **THEN** only the typed dispatcher starts, and it refuses input that is not a valid request

#### Scenario: Caller sets an interpreter variable
- **WHEN** a caller tries to send an environment variable that changes the Python import path
- **THEN** the dispatcher starts without that variable

### Requirement: SSH access is restricted to certificates
The sample SSH configuration MUST accept only certificates from the configured user CA, for the one dispatcher account and from the configured source addresses. It MUST disable passwords, static authorized keys, terminals, forwarding, user startup scripts and root login.

#### Scenario: Plain key without a certificate
- **WHEN** a client offers an SSH key that has no valid certificate
- **THEN** authentication fails, and the dispatcher does not start

### Requirement: Privilege escalation repeats the target scope
The sample sudo rules MUST permit only the fixed container commands for each granted action and container. A rule MUST name one container and MUST NOT use a wildcard for it. A snapshot rule MUST pin the broker snapshot-name format.

#### Scenario: Container without a grant
- **WHEN** the dispatcher account asks sudo to run a permitted verb on a container that has no grant
- **THEN** sudo refuses the command

### Requirement: Installation is proven without a live node
A repeatable check MUST install the built wheel in a clean container and use the sample files with synthetic keys and a substitute for the container tool. It MUST run without a network after installation.

#### Scenario: Lease is presented twice
- **WHEN** the check presents the same valid lease a second time
- **THEN** the dispatcher returns the stored result marked as a replay, and the container tool has run exactly once
