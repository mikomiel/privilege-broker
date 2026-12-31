## ADDED Requirements

### Requirement: Pull executor routes isolate executor identities and filter with minimal descriptors
In `pull` mode, the broker MUST expose `GET /v1/pve/work`, `POST /v1/pve/requests/{request_id}/claim`, `GET /v1/pve/requests/{request_id}/recovery`, and `POST /v1/pve/requests/{request_id}/result` exclusively to verified mTLS identities configured in `PVE_BROKER_EXECUTORS_JSON`, which MUST be disjoint from requester identities (`PVE_BROKER_MTLS_CLIENTS_JSON`) and UniFi identities. `GET /v1/pve/work` MUST accept `X-PVE-Executor-Capabilities` to filter work discovery only (absent defaults to baseline `ct.lifecycle`; malformed or unknown tokens fail closed) and MUST return at most 20 minimal execution descriptors (`request_id`, `action`, `target_kind`, `target_id`, `arguments_digest`, `expires_at`) without requester names, reasons, or free-form approval text, plus at most 20 `recover_ids` owned by the calling executor whose grant window has ended with no stored result.

#### Scenario: Requester calls an executor route
- **WHEN** a verified requester identity calls `/v1/pve/work`, `/claim`, `/recovery`, or executor `/result`
- **THEN** the broker refuses with HTTP 403 (`access_denied`) without disclosing request state

#### Scenario: Capability header omits an action class
- **WHEN** an executor requests `/v1/pve/work` without declaring the capability for an approved request
- **THEN** the request is neither listed in `candidates` nor claimable by that executor, and declaring a capability never bypasses Policy v3 or `EXCLUDED_ACTIONS`

### Requirement: Pull execution enforces two-phase locality checks
Before calling `POST /v1/pve/requests/{request_id}/claim`, `privilege-broker-pve-executor` MUST confirm locally that the target guest exists on this node so a non-hosting node never consumes a grant. Immediately after persisting its durable local claim and before invoking any backend, the executor MUST recheck target locality on this node.

#### Scenario: Target is absent before claim
- **WHEN** a candidate target is not hosted on the polling node
- **THEN** the executor skips `/claim` without consuming authorization, allowing the hosting node to claim it

#### Scenario: Target migrates after claim
- **WHEN** a target leaves the node between the pre-claim locality check and the post-claim recheck
- **THEN** the executor does not dispatch, does not reassign the request to another node, and reports `refused` with code `TARGET_MOVED`

### Requirement: Pull claims issue one short-lived `pve-grant-v1` and never re-grant
The broker MUST persist `arguments_digest` separately from `broker_requests.digest` (the canonical request/approval display digest) on every `pull` request and verify recomputed `arguments_digest` against `row["arguments_digest"]` at `/claim`. The broker MUST reserve an approved unclaimed `pull` request atomically in SQLite (`WHERE request_id = :id AND execution_mode = 'pull' AND status = 'approved' AND claimed_at IS NULL AND COALESCE(certificate_fetched, 0) = 0 AND expires_at > :now`, checking `rowcount == 1`) before signing an Ed25519 `pve-grant-v1` grant (`schema`, `request_id`, `approval_id`, `request_digest`, `arguments_digest`, `executor`, `policy_version`, `policy_revision`, `issued_at`, `expires_at`) with TTL at most 90 seconds. The executor MUST verify the signature, schema, `executor == local_identity`, `request_id`, `request_digest` format, recomputed `arguments_digest`, `policy_version == local_policy.version` (and `policy_revision` when configured/pinned for `#143`), `issued_at <= now < expires_at`, `expires_at - issued_at <= 90`, and local Policy v3 before persisting the durable local claim (`ClaimStore` with `PRAGMA synchronous=FULL`) or dispatching.

#### Scenario: Claim reply is lost
- **WHEN** the broker commits the claim and returns `pve-grant-v1` but the response is lost
- **THEN** any second `/claim` call is refused with HTTP 409 (`request_state_conflict`), no second grant is minted, and recovery is available only via read-only `/recovery` after `grant_expires_at <= now`

#### Scenario: Grant is tampered, mismatched in policy version, or addressed to another executor
- **WHEN** a presented grant fails signature, `request_digest`/`arguments_digest`, `policy_version`/`policy_revision`, executor-identity, TTL, expiry, or Policy v3 verification
- **THEN** the executor refuses dispatch without writing an executable claim

### Requirement: Durable UPID tracking and read-only recovery prevent blind redispatch
When a backend returns an asynchronous task UPID, `privilege-broker-pve-executor` MUST persist that UPID in its local non-NFS `ClaimStore` before completing polling or reporting results. Durable UPIDs support bounded polling and safe single-pass read-back. `GET /v1/pve/requests/{request_id}/recovery` MUST be read-only (never issuing a grant or write authority) and available only to `claimed_by` when `result_state IS NULL` and `grant_expires_at <= now`. It MUST return the digest-checked proposal and `read_back_permitted`, which is true only when the present policy and the advertised capability permit the operation. A changed policy or missing capability MUST NOT refuse `/recovery` or `/result`. A lost dispatch without a durable UPID MUST be reported as `uncertain` and MUST NOT be retried or reassigned.

#### Scenario: Executor crashes after persisting UPID
- **WHEN** the executor restarts with a local claim containing a UPID and no delivered result
- **THEN** it reads `/recovery` (without re-executing), checks local PVE task history for that UPID, optionally performs safe single-pass read-back, and reports the determined outcome or `uncertain`

#### Scenario: Executor crashes before persisting UPID
- **WHEN** the executor restarts after a claim whose local state has no durable UPID
- **THEN** it reports `uncertain` (`NO_UPID_AFTER_CLAIM`), never retries dispatch, and never asks another node to execute

#### Scenario: Policy changes after the claim
- **WHEN** the present policy no longer permits a claimed operation whose grant ended without a result
- **THEN** `/recovery` returns the proposal with `read_back_permitted: false`, the executor does not read the target, and `/result` still accepts its report

### Requirement: Broker distinguishes verified executor results from legacy worker claims
The broker MUST accept `POST /v1/pve/requests/{request_id}/result` idempotently from `claimed_by` for `execution_mode = 'pull'` requests, persisting `result_verified = 1` and reporting `verified: true` with `execution_source: "executor"` (indicating authenticated executor identity, not hypervisor attestation). Legacy `execution_mode = 'ssh'` reports on `POST /v1/broker/requests/{request_id}/result` MUST remain marked `verified: false` and MUST be rejected on `pull` rows. Identical replays MUST return HTTP 200 without duplicate audit events; conflicting reports MUST store `uncertain` (`CONFLICTING_REPORTS`), write `pve_execution_result_conflict`, open an unknown-outcome case, and return HTTP 409 (`result_conflict`).

#### Scenario: Result delivery reply is lost
- **WHEN** the claiming executor repeats an identical result POST after a network drop
- **THEN** the broker returns HTTP 200 without modifying state, adding a duplicate audit event, or triggering execution

#### Scenario: Non-claiming executor reports a result
- **WHEN** a different executor identity posts a result for a claimed request
- **THEN** the broker refuses with HTTP 409 (`result_conflict`) and preserves stored state

### Requirement: Audit events and Prometheus metrics stay bounded in cardinality
The broker MUST emit `pve_execution_claimed`, `pve_execution_result`, and `pve_execution_result_conflict` in `broker_audit_events` (and `broker_event_totals`) without secrets or free-form request text. Prometheus metrics MUST use only fixed bounded label sets (`outcome`, `state`, `event`, `component`) and MUST NOT place `request_id`, target IDs, executor identities, source IPs, UPIDs, or reasons in metric labels.

#### Scenario: New target and executor process requests
- **WHEN** requests execute across additional targets or request IDs
- **THEN** Prometheus label cardinality remains constant

### Requirement: `privilege-broker-pve-executor` runs outbound-only with dual backends and zero server dependencies
`privilege-broker-pve-executor` MUST require only base-package dependencies (no `server` extra), open zero inbound listening ports, require no SSH, reject redirects on broker and local PVE connections, and support `--once`, side-effect-free `--check`, and `sd_notify`. Its primary `api` backend MUST connect only to `https://127.0.0.1:8006/api2/json` with a pinned local certificate and a deployer-supplied regular `0600` API token file (never read from argv or logged). Its optional `pct` parity backend MUST reuse the fixed non-shell `sudo pct` dispatcher logic under the same grant, `ClaimStore`, and Policy v3 checks.

#### Scenario: Check mode runs on a node
- **WHEN** `privilege-broker-pve-executor --check` executes
- **THEN** it validates config, Policy v3, token file mode, trust material, `ClaimStore` read-only copy, and local PVE reachability without claiming work, executing operations, or modifying state

#### Scenario: Local PVE API returns a redirect or token file is group-readable
- **WHEN** the local HTTPS endpoint responds with HTTP 3xx or the token file permissions are broader than `0600`
- **THEN** the executor refuses the call and fails closed

### Requirement: Policy v3 and permanent `EXCLUDED_ACTIONS` govern both broker and executor
The single canonical loader in `privilege_broker/pve/common.py` MUST support closed Policy `version: 3` (`version`, `denied_targets`, `mutations`, `reads`, `limits`) with separate `ct` and `vm` mutation namespaces, strict positive integers rejecting booleans, hard limit ceilings, and backward-compatible `version: 2` loading with identical `ct.*` mutation decisions and zero implicit read grants. `ct.exec`, `ct.enter`, `ct.push`, `ct.pull`, `vm.guest_exec`, `ct.destroy`, `ct.purge`, `vm.destroy`, `vm.purge`, `security.revoke`, `security.reconfigure`, and IAM/ACL/token mutations (`iam.*`, `acl.*`, `token.*`, `access.*`) MUST remain permanently ungrantable regardless of policy contents. Parameterized Wave 3 actions MUST use `pve-proposal-v1` with closed per-action parameter schemas and `pre_state_digest` verification.

#### Scenario: Policy v3 sets a boolean limit or grants an excluded action
- **WHEN** a policy sets `max_read_lines: true` or grants `ct.exec` or `vm.destroy` or `token.create`
- **THEN** `load_policy()` fails closed with `PolicyError`

#### Scenario: Target state drifts before Wave 3 execution
- **WHEN** the executor computes a local pre-state digest that differs from the approved `pve-proposal-v1` `pre_state_digest`
- **THEN** the executor refuses dispatch and reports `refused` with code `PRE_STATE_MISMATCH`

### Requirement: Pull execution mode, stateless bridge, and Go MCP preserve least privilege
The broker MUST support `PVE_BROKER_EXECUTION_MODE=pull|ssh` (default `ssh`), persist `execution_mode` per request so upgrades and rollbacks never reinterpret legacy `ssh` rows, and run in `pull` mode without `PVE_BROKER_CA_KEY_PATH`, `PVE_BROKER_CERT_SOURCE`, or `ssh-keygen`, reporting `certificate_authority: "not_required"` on `/ready`. In `pull` mode, the bridge MUST operate statelessly (`Idempotency-Key`, no ephemeral SSH keys, zero local `state_dir` files) while retaining forced-command SSH mode for `ssh`. The Go MCP server MUST support direct mTLS broker access, explicit `ToolAnnotations`, closed failure outcomes (`refused`, `not_sent`, `uncertain`), and MUST refuse any remote network bind without explicit client authentication.

#### Scenario: Remote MCP listener lacks client authentication
- **WHEN** the Go MCP server is configured to bind a remote network listener without explicit TLS client authentication
- **THEN** startup fails closed without opening a listener

#### Scenario: Broker runs in pull mode without CA key
- **WHEN** `PVE_BROKER_EXECUTION_MODE=pull` starts with no `PVE_BROKER_CA_KEY_PATH` and no `ssh-keygen`
- **THEN** startup succeeds and `/ready` reports `certificate_authority: "not_required"`

## MODIFIED Requirements

### Requirement: PVE operations remain a closed set
The PVE provider MUST support only policy-allowed container and (under Policy v3 in `pull` mode) VM operations from the closed action set enforced by both broker and executor (`ct.start`, `ct.stop`, `ct.reboot`, `ct.shutdown`, `ct.snapshot`, `ct.snapshot_prune`, `vm.start`, `vm.stop`, `vm.reboot`, `vm.shutdown`, `vm.snapshot`, `vm.snapshot_prune`, plus separately reviewed Wave 3 `pve-proposal-v1` actions). Destruction (`ct.destroy`, `ct.purge`, `vm.destroy`, `vm.purge`), interactive/arbitrary execution (`ct.exec`, `ct.enter`, `ct.push`, `ct.pull`, `vm.guest_exec`), security/IAM/ACL/token mutations, arbitrary shell, arbitrary command arguments, and unknown actions MUST remain ungrantable.

#### Scenario: Policy names an unknown or excluded action
- **WHEN** a policy grants an action outside the supported closed set or inside `EXCLUDED_ACTIONS`
- **THEN** policy loading fails rather than accepting an extension or silently ignoring it

#### Scenario: A target has no grant or is denied
- **WHEN** a known operation is requested for a target not granted for that action or present in `denied_targets`
- **THEN** broker and executor each refuse the operation
