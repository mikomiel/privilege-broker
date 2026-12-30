## ADDED Requirements

### Requirement: Trusted headers come only from a loopback peer
The broker MUST accept an agent identity header, the operator proxy token header and the client address header only on a connection whose peer address is `127.0.0.1` or `::1`. A connection without a peer address MUST count as not loopback. Forwarded headers MUST NOT change the peer address.

#### Scenario: Neighbour sends the headers over a network
- **WHEN** a caller with a non-loopback peer address sends a listed identity and source address
- **THEN** the broker refuses the call

#### Scenario: Connection without a peer address
- **WHEN** a connection has no peer address and sends a trusted header
- **THEN** the broker refuses the identity and the operator token, and ignores the client address header

#### Scenario: Forwarded header claims loopback
- **WHEN** a non-loopback caller sends a forwarded header with a loopback address
- **THEN** the peer address stays unchanged and the broker refuses the call

### Requirement: No setting trusts a network range
The broker MUST NOT offer a setting that adds a proxy address or network to the trusted peers. The start MUST fail when a configured agent source address is a range.

#### Scenario: Unrestricted range
- **WHEN** a source address in the PVE client map or the UniFi policy is `0.0.0.0/0` or `::/0`
- **THEN** the service does not start

### Requirement: The TLS proxy is trusted for the approval page
The documentation MUST say, for each supported deployment and also for host networking, that a proxy that ends the TLS of the browser is trusted for the approval of the operator. It MUST say that a compromised proxy can get an approval for its own request when an operator uses the passkey, and that a separate container does not prevent this.

#### Scenario: Deployer reads the trust statement
- **WHEN** a deployer reads the installation guide for host networking or for the shared namespace
- **THEN** the guide names the proxy as trusted for approvals and names the effect of a compromised proxy

### Requirement: A shared namespace contains only the broker and its proxy
The supported deployment with a proxy in another container MUST use one shared network namespace with the broker and the proxy as its only application containers. An infra container that only owns the namespace is permitted. The containers MUST NOT share the IPC, UTS, PID or mount namespace. A restart of one application container MUST keep the network namespace. Host networking MUST stay a supported deployment.

#### Scenario: Only the network namespace is shared
- **WHEN** the sample deployment runs
- **THEN** the broker and the proxy have the same network namespace and different IPC and UTS namespaces

#### Scenario: Broker restarts
- **WHEN** the broker container restarts
- **THEN** the proxy reaches it again on the loopback address without a change

### Requirement: The shared namespace does not publish the broker port
The deployment with a shared namespace MUST publish only the browser and agent ports of the proxy, and MUST NOT publish the broker port. Its documentation MUST say that each process in the namespace can assert each agent identity.

#### Scenario: Container outside the namespace
- **WHEN** a container on the same network, outside the namespace, connects to the broker port
- **THEN** the connection is refused

### Requirement: The source address binding stays meaningful
A deployment with a shared namespace MUST NOT be documented as supported until a test on a real host shows that the proxy receives the address of the agent. The documentation MUST NOT tell a deployer to list a translated address.

#### Scenario: Published port translates the address
- **WHEN** the proxy sees an address of the container network instead of the agent address
- **THEN** the broker refuses the agent and the deployment fails its acceptance test

### Requirement: The firewall guidance matches published ports
The documentation of the shared namespace MUST say that host rules for incoming traffic do not protect a published port. It MUST name a control in the forward path that permits the agent port only from the agent host, and a check from another machine. The control MUST NOT depend on a pod address that can change.

#### Scenario: Another machine calls the agent port
- **WHEN** the documented control is active and a machine that is not the agent host connects to the agent port
- **THEN** it gets no connection, and the agent host still gets one

### Requirement: First enrollment works without a broker port on the host
The documentation of the shared namespace MUST give a command that starts the first enrollment in the broker container. The enrollment key MUST NOT go to the proxy container or into the process list. The deployment MUST NOT be documented as supported until enrollment, sign-in and one approval pass on a real host.

#### Scenario: First enrollment
- **WHEN** the operator runs the documented command on the host and opens the enrollment page through the proxy
- **THEN** the operator can enroll a passkey, sign in and approve a request

#### Scenario: Enrollment through the proxy
- **WHEN** a caller sends the start of the first enrollment to a listener of the proxy
- **THEN** the proxy refuses the call and does not contact the service
