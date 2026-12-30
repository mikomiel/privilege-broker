## Why

The current Proxmox VE (PVE) path depends on ephemeral OpenSSH user certificates, a stateful agent-side bridge writing keys and input files to disk, a polling worker that dials nodes over SSH, and a forced-command `sudo pct` dispatcher. That design leaves four concrete gaps:

1. Inbound SSH trust material (`ssh-keygen`, CA private key, `known_hosts`, `sshd` forced-command wrappers, and `sudoers`) widens the host setup and rollback surface compared to outbound mTLS pull execution.
2. The worker result reported on `POST /v1/broker/requests/{request_id}/result` shares the requester identity, so the broker must treat it as an unverified claim (`verified: false`).
3. At-most-once dispatch is scoped to one host and one claim database; cross-node guest migration inside an approval lifetime needs broker-side single-executor claim binding ([#133](https://github.com/mikomiel/privilege-broker/issues/133)).
4. Read-only PVE visibility and bounded diagnostics have no standalone non-SSH contract separated from mutation authority, signing keys, and audit journals.

This change freezes the architecture and specifications for Wave 1–3 implementation before executable code changes begin. This pull request contains OpenSpec documents only and authorizes no code change, release, or deployment.

## What Changes

- **Outbound pull executor protocol (`pve-grant-v1`) and `/v1/pve/*` routes** ([#393](https://github.com/mikomiel/privilege-broker/issues/393), [#395](https://github.com/mikomiel/privilege-broker/issues/395), [#396](https://github.com/mikomiel/privilege-broker/issues/396)): mirror `privilege_broker/unifi.py` claim, grant, recovery, and result semantics with distinct executor mTLS identities, pre-claim and post-claim locality checks, atomic SQLite claim binding, a short-lived Ed25519 grant (`TTL <= 90s`), durable UPID tracking, read-only crash reconciliation, and verified executor-submitted results.
- **Expiry boundary alignment and atomic approval withdrawal** ([#200](https://github.com/mikomiel/privilege-broker/issues/200)): resolve the `pve_expired` (`<`) versus `unifi_expired` (`>=`) boundary discrepancy on `main` (`150a3b98d5d82c0d71965df6c4639af9e50526b9`) by standardizing on the half-open interval `[issued_at, expires_at)` (`now >= expires_at` is expired) and serializing approval withdrawal against both SSH certificate issuance and pull claim.
- **Dual-backend `privilege-broker-pve-executor`** ([#396](https://github.com/mikomiel/privilege-broker/issues/396)): base-package-only outbound mTLS daemon with zero inbound ports, zero SSH, `--once`, side-effect-free `--check`, and `sd_notify`. Primary backend calls the local PVE HTTPS API (`https://127.0.0.1:8006/api2/json`) with a pinned local certificate and least-privilege API token file; optional migration parity backend reuses the fixed `sudo pct` dispatcher logic.
- **Non-SSH broker mode, stateless bridge, requester listing, and Go MCP updates** ([#397](https://github.com/mikomiel/privilege-broker/issues/397), [#102](https://github.com/mikomiel/privilege-broker/issues/102), [#411](https://github.com/mikomiel/privilege-broker/issues/411)): add `PVE_BROKER_EXECUTION_MODE=pull|ssh` (default `ssh`), persisted per-request `execution_mode`, keyless pull requests, deterministic HTTP 409 refusal of SSH certificate/lease routes for pull rows, stateless mTLS bridge mode, requester listing parity, and Go MCP direct mTLS client support with explicit `ToolAnnotations`, closed failure outcomes, and opt-in authenticated remote placement.
- **Policy v3 schema, canonical shared loader, and `pve-proposal-v1`** ([#394](https://github.com/mikomiel/privilege-broker/issues/394), [#400](https://github.com/mikomiel/privilege-broker/issues/400)–[#404](https://github.com/mikomiel/privilege-broker/issues/404), [#412](https://github.com/mikomiel/privilege-broker/issues/412)): closed Policy v3 structure with `denied_targets` precedence, separate `ct` and `vm` mutation namespaces, per-target R1 `reads` and `host_units` allowlists, strict integer `limits`, backward-compatible v2 loading with zero implicit read grants, expanded permanent `EXCLUDED_ACTIONS`, and pre-state-digest-bound `pve-proposal-v1` envelopes for Wave 3.
- **Standalone non-SSH Typed Read Lane (`pve-read-lane`)** ([#398](https://github.com/mikomiel/privilege-broker/issues/398), [#399](https://github.com/mikomiel/privilege-broker/issues/399)): separate read-only process, `/v1/pve/reads` prefix, read-only PVE token, payload-free read audit sink, static import-boundary proof, four-tier risk model (`R0`–`R3`), bounded `pve-read.v1` envelope with pre-serialization caps, hidden/bidi character sanitization, fail-closed secondary credential-envelope tripwire, and mode-separated Go Read MCP.

## Capabilities

### New Capabilities

- `pve-read-lane`: standalone non-SSH typed read and bounded node-diagnostic lane with structural non-mutation isolation, four-tier risk classification (`R0`–`R3`), `pve-read.v1` output contract, and mode-separated Go Read MCP.

### Modified Capabilities

- `pve-execution`: adds outbound pull executor routes (`/v1/pve/*`), `pve-grant-v1`, executor locality checks, durable UPID and recovery reconciliation, verified executor-submitted results, dual-backend `privilege-broker-pve-executor`, Policy v3 enforcement, permanent `EXCLUDED_ACTIONS`, `pve-proposal-v1`, and non-SSH broker/bridge/MCP execution mode.
- `operation-authorization`: adds pull-mode mutual exclusion with SSH certificate issuance, half-open expiry boundary alignment (`[issued_at, expires_at)`), transactional approval withdrawal competing atomically with execution pickup, `pve-grant-v1` binding, `denied_targets` load-time overlap failure, and operator-visible trust limits ([#141](https://github.com/mikomiel/privilege-broker/issues/141)).
- `agent-api`: adds keyless `POST /v1/broker/requests` in `pull` mode, deterministic refusal of SSH cert/lease routes on pull requests, requester request listing (`GET /v1/broker/requests`), `execution_mode_mismatch` refusal code, closed Go MCP failure outcomes, and backward-compatible schema step 16 status fields.

## Non-Goals

- Arbitrary shell execution, interactive consoles, file push/pull (`ct.exec`, `ct.enter`, `ct.push`, `ct.pull`, `vm.guest_exec`), destructive guest removal (`ct.destroy`, `ct.purge`, `vm.destroy`, `vm.purge`), or IAM/ACL/token mutations.
- Implementing Wave 1–3 executable code, SQLite migrations, Go binaries, Ansible roles, or package releases in this change.
- Removing legacy `ssh` mode (`pve-operate-v1`) in this change; dual-mode coexistence and explicit rollback remain required until runtime acceptance completes.
- Replacing passkey approval, relying on regex redaction as the primary secret control, or promising exactly-once external hypervisor effects.
- Designing or approving `R2` sensitive reads, hardware trusted-display attestation channels, or automatic cross-node retry/reassignment after a claim is issued.
- Deploying to production hosts or claiming runtime verification from specification or unit-test work.

## Impact

- **This PR (Wave 0):** documentation only under `openspec/changes/pve-non-ssh-execution-and-read-lane/` (ordinary paths per `.github/merge-guard.toml`). Zero executable code or runtime state changes.
- **Follow-on implementation PRs (Waves 1–3):** touch `privilege_broker/core/` (`migrations.py` step 16, `audit.py`, `codes.py`, `metrics.py`, `pickup.py`, `text.py`, `version.py`), `privilege_broker/pve/` (`common.py`, `authorization.py`, `service.py`, `bridge.py`, `dispatcher.py`, new executor and read-lane modules), `mcp-server/`, `tests/schemas/step-16.sql`, and docs. Each executable PR is sensitive under `.github/merge-guard.toml`.
- **Product vs. deployment split:** the product ships policy loaders, protocol handlers, daemons, CLI checks, and static import-boundary tests; deployers own TLS termination, CA/mTLS trust roots, certificate issuance, `0600` PVE API token files, Policy v3 contents, `denied_targets`, `host_units`, executor placement, SQLite storage, backups, and cutover timing.

## References

- Design tracking issue: [#393](https://github.com/mikomiel/privilege-broker/issues/393)
- Follow-on slices: [#394](https://github.com/mikomiel/privilege-broker/issues/394), [#395](https://github.com/mikomiel/privilege-broker/issues/395), [#396](https://github.com/mikomiel/privilege-broker/issues/396), [#397](https://github.com/mikomiel/privilege-broker/issues/397), [#398](https://github.com/mikomiel/privilege-broker/issues/398), [#399](https://github.com/mikomiel/privilege-broker/issues/399), [#400](https://github.com/mikomiel/privilege-broker/issues/400), [#401](https://github.com/mikomiel/privilege-broker/issues/401), [#402](https://github.com/mikomiel/privilege-broker/issues/402), [#403](https://github.com/mikomiel/privilege-broker/issues/403), [#404](https://github.com/mikomiel/privilege-broker/issues/404)
- Cross-cutting issues: [#102](https://github.com/mikomiel/privilege-broker/issues/102), [#133](https://github.com/mikomiel/privilege-broker/issues/133), [#141](https://github.com/mikomiel/privilege-broker/issues/141), [#200](https://github.com/mikomiel/privilege-broker/issues/200), [#278](https://github.com/mikomiel/privilege-broker/issues/278), [#411](https://github.com/mikomiel/privilege-broker/issues/411), [#412](https://github.com/mikomiel/privilege-broker/issues/412)
- Baseline ref: `main` at `150a3b98d5d82c0d71965df6c4639af9e50526b9` (schema step 15).
