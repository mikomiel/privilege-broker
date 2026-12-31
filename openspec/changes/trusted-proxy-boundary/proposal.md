## Why

The broker reads trusted headers only from a loopback peer. A reverse proxy that runs in another container, with its own network namespace, thus cannot forward the identity of an agent ([Issue #289](https://github.com/mikomiel/privilege-broker/issues/289)). The loopback rule is also the only thing that separates the proxy from each other process that can assert any agent. A change to this boundary needs a written decision before code.

This change contains OpenSpec documents only. It authorizes no code change, release or deployment.

## What Changes

- Support a proxy in another container through one shared network namespace, owned by a Podman pod, on the condition that the test passes. The broker and the proxy are its only application containers, and the pod shares no other namespace. The trust rule in the code stays the same.
- Verify this arrangement on a test host before any document calls it supported. The test includes the source address that the proxy sees, the firewall, the first enrollment and one approval.
- Treat a connection without a peer address as not loopback in the request limits, and pin all refusals with tests.
- State that a proxy that ends the TLS of the browser is trusted for the approval page. This is also true for the present loopback arrangement. A separate container does not change it.
- Add a sample pod definition and the related documentation. Host networking and loopback only stay the default, and the sample proxies (nginx and Caddy) do not change. The pod sample with the updater needs Podman 5.0 or later.

## Capabilities

### New Capabilities

- `frontend-trust`: which connections can assert a trusted header, what trust the TLS proxy has, what a deployment with a shared network namespace must contain, and which settings the broker refuses.

### Modified Capabilities

None. `operation-authorization` keeps its requirement that identity comes from verified transport context.

## Non-goals

- A trusted address, address list or network range for a proxy.
- A Unix socket listener. The design compares it and does not select it.
- TLS or mTLS inside the broker.
- A proxy on another host.
- In the pod arrangement: the read lane, `/metrics` from the host, a notification URL on the host loopback, agents on the broker host and IPv6.
- A monitoring listener in the sample proxies.
- Traefik as the proxy.
- Protection against a compromised TLS proxy.
- Several certificate source networks (`PVE_BROKER_CERT_SOURCE`).
- A change to agent identity names, `PVE_BROKER_MTLS_CLIENTS_JSON`, wire formats, leases or certificates.
- Rootless Podman, Docker and Kubernetes. Nobody tested them for this change.

## Impact

Source: a small change in `privilege_broker/core/limits.py`, new tests, sample files under `examples/` and documentation (`docs/configuration.md`, `docs/first-installation.md`, `docs/updater.md`). No route, table or setting changes. Existing installations with host networking need no action. The change touches a trust boundary: each implementation pull request needs independent review and a human merge.
