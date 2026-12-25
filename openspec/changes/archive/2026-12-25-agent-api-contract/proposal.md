## Why

An agent must read English text to learn why the broker refused a request. If the reply to a create call is lost, the agent cannot repeat the call safely. A PVE create reply has no approval link. After the worker fetches a certificate, the broker still reports `not_executed`, and the result exists only in a file on the worker host.

## What Changes

- Give each JSON refusal a stable `code` next to the text in `detail`. HTTP statuses do not change.
- Return `approval_url` for a new PVE request and `expires_at` for a UniFi request, and tell the client when to ask again with `poll_after_seconds`.
- Accept an optional `Idempotency-Key` when a client creates a request with either provider.
- Let the PVE worker report a fixed state and a short code. The status reply marks them with `verified: false`, and the page says `reported by the worker, not verified`.
- Let the bridge compare the returned SSH key fingerprint with its own key before it gives the approval link to anyone, and repeat a lost create call once.

**Breaking for a strict client:** the PVE `execution_state` gets the new values `awaiting_report` and `refused`, and it no longer stays `not_executed` after the certificate was fetched. The release notes name this.

## Capabilities

### New Capabilities

- `agent-api`: refusal codes, idempotent creation, the approval link and the poll interval.

### Modified Capabilities

- `pve-execution`: the reported result of a PVE operation, and the fingerprint check of the bridge.

## Non-goals

- A new API version, a long poll, a webhook or a push to the agent.
- A verified PVE result. An independent source comes first; see [issue #141](https://github.com/mikomiel/privilege-broker/issues/141).
- A change of the UniFi result route.
- An MCP tool that sends a result, and a request key in the MCP tools or the bridge frame.
- Broker access for the dispatcher or a node.
- Retention, metrics, alerts and the operator action for an unknown outcome. They belong to [issue #156](https://github.com/mikomiel/privilege-broker/issues/156).

## Impact

The change touches the core HTTP modules, both providers, the operator pages, the broker client, the bridge, the worker and their documentation. It adds three schema steps with nullable columns. Lease, certificate, canonical request, signature and expiry do not change. There is no new runtime dependency.

Deployers upgrade the broker first, then the bridge, then the worker. The upgrade itself is separate work.

Issue: [#155](https://github.com/mikomiel/privilege-broker/issues/155)
