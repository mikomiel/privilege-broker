## Status and Ownership Boundary

Baseline source on `main` is `150a3b98d5d82c0d71965df6c4639af9e50526b9` (database schema step 15 in `tests/schemas/step-15.sql`). All additions in this document are **planned** until implemented, reviewed, merged, deployed, and runtime-verified in their respective waves.

| Concern | Product owner (`privilege-broker`) | Deployer owner |
| --- | --- | --- |
| Wire contracts, claim SQL, grant verification, refusal codes, envelope schemas | Canonical Python & Go code + test vectors | N/A |
| Policy schema validation (`v2`/`v3`), overlap checks, `EXCLUDED_ACTIONS` | `privilege_broker/pve/common.py` + `authorization.py` | Actual `policy.json` targets, `denied_targets`, `host_units`, limits |
| Broker/executor/read authentication & network exposure | Fail-closed identity extractors, mTLS client, no-redirect transport | TLS frontend, CA roots, client certs, allowed source IPs, firewall rules |
| Hypervisor credentials | `0600` regular-file token reader, typed API allowlist | Provisioning least-privilege PVE API tokens (`api` and `PVEAuditor` roles) |
| Durability & operations | Forward-only SQLite step 16, local `ClaimStore`, `--check`, `sd_notify`, metrics | Local non-NFS storage, backups, monitoring scrape, drain/cutover timing |

All examples below use synthetic documentation values (`*.example.test`, `192.0.2.x`, `198.51.100.x`, container `7001`, VM `8001`).

## Architecture Overview

```text
Mutation path (pull mode):
  Agent -> Go MCP (direct-mTLS stdio)
        -> mTLS (requester identity) -> Broker (/v1/broker/requests)
                                            |
                                      Operator passkey (WebAuthn)
                                            |
  PVE Node: privilege-broker-pve-executor <-+ mTLS (executor identity, outbound only)
            (GET /v1/pve/work -> pre-claim locality -> POST /claim ->
             ClaimStore + post-claim locality -> local PVE HTTPS API :8006 ->
             durable UPID -> bounded poll / read-back -> POST /result)

Read lane (deferred beyond merged R0 metadata; completely separate process, credentials, and audit sink):
  Agent -> Go Read MCP (--mode=read, zero mutation tools)
        -> mTLS (read requester identity) -> privilege-broker-pve-read (/v1/pve/reads)
        -> PVEAuditor API token / bounded local non-SSH diagnostic collector
        -> pve-read.v1 envelope (sanitized, capped, untrusted_output: true)
        -> payload-free read audit sink (separate from broker_audit_events)
```

## 1. Outbound Pull Executor Protocol (`pve-grant-v1`) and `/v1/pve/*` Routes

This protocol directly reuses the claim/grant/recovery structure of `privilege_broker/unifi.py` (`_work_approved_sql`, `_work_recover_sql`, `claim`, `recovery`, `result`) and `privilege_broker/core/signing.py` (`SigningKey` / `verify_signature`) rather than inventing a parallel broker mechanism.

### 1.1 Identity Separation and Allowed Source IPs

- Requester identities are configured in `PVE_BROKER_MTLS_CLIENTS_JSON` (mapping identity string to IP or non-empty IP list).
- Executor identities are configured in a separate `PVE_BROKER_EXECUTORS_JSON` (same IP / list-of-IPs shape).
- Startup validation in `read_settings()` fails closed on any overlap between:
  - PVE requester identities (`PVE_BROKER_MTLS_CLIENTS_JSON`),
  - PVE executor identities (`PVE_BROKER_EXECUTORS_JSON`),
  - UniFi requester and executor identities (`unifi_policy.requesters`, `unifi_policy.executor`), and
  - Read-lane requester identities (when co-deployed).
- `/v1/pve/work`, `/v1/pve/requests/{request_id}/claim`, `/v1/pve/requests/{request_id}/recovery`, and `/v1/pve/requests/{request_id}/result` accept **only** verified executor identities from `PVE_BROKER_EXECUTORS_JSON`. Any requester identity or unknown caller receives `403` (`Code.ACCESS_DENIED`) before reading request state.
- Requester `POST /v1/broker/requests/{request_id}/result` remains restricted to legacy `execution_mode = 'ssh'` rows and refuses `execution_mode = 'pull'` rows with `409` (`Code.EXECUTION_MODE_MISMATCH`).
- Component version reporting (`privilege_broker/core/version.py`) adds `"pve-executor"` to an executor-only `PVE_EXECUTOR_COMPONENTS` set so component headers are informational only and never affect authorization.

### 1.2 Route Contract and Locality Gap Resolution (`#393`, `#395`, `#396`)

| Route | Caller | Purpose |
| --- | --- | --- |
| `GET /v1/pve/work` | Executor mTLS | Return minimal candidate descriptors and executor-owned `recover_ids` |
| `POST /v1/pve/requests/{request_id}/claim` | Executor mTLS | Atomically reserve one approved `pull` request and issue `pve-grant-v1` |
| `GET /v1/pve/requests/{request_id}/recovery` | Executor mTLS (`claimed_by`) | Read-only reconciliation descriptor after `grant_expires_at <= now` |
| `POST /v1/pve/requests/{request_id}/result` | Executor mTLS (`claimed_by`) | Idempotent verified execution result submission |

`GET /v1/pve/work`:

- Reads the optional header `X-PVE-Executor-Capabilities` (comma-separated closed capability tokens, e.g. `ct.lifecycle`, `ct.snapshot`, `vm.lifecycle`, `vm.snapshot`, `node.service`). Duplicate headers, unknown tokens, or malformed values fail closed with `400` (`Code.INVALID_REQUEST`). An absent header defaults to baseline `{"ct.lifecycle"}` (mirroring UniFi's absent-capability baseline).
- Capability headers **only filter work discovery**. Both the broker (at `claim`) and the executor (before dispatch) independently enforce Policy v3 and capability checks. At `recovery` the broker evaluates both checks but never refuses because of them: the operation can already have run, and a refusal after a policy change would hide an unknown outcome from the only executor that can report it. The reply is `{"proposal": <canonical proposal object>, "read_back_permitted": <bool>}`; with `false`, the executor must not read the target and reports from its `ClaimStore` and the status of its own UPID, or `uncertain`. `result` depends on neither check.
- Returns JSON:

```json
{
  "candidates": [
    {
      "request_id": "00000000-0000-4000-8000-000000000001",
      "action": "ct.reboot",
      "target_kind": "ct",
      "target_id": 7001,
      "arguments_digest": "<64 lowercase hex sha256>",
      "expires_at": 1798625200
    }
  ],
  "recover_ids": [
    "00000000-0000-4000-8000-000000000002"
  ]
}
```

- Minimal descriptor invariant: `candidates` carries **only** `request_id`, `action`, `target_kind`, `target_id`, `arguments_digest`, and `expires_at` — never `reason`, `requester`, `self_reported_hostname`, `approved_by`, or free-form text. Both `candidates` and `recover_ids` are bounded to at most 20 entries ordered by `(expires_at, request_id)` / `(claimed_at, request_id)`.
- `recover_ids` lists only rows where `execution_mode = 'pull'`, `claimed_by = :executor`, `result_state IS NULL`, and `grant_expires_at <= :now`.

Two-phase locality protocol (solving the non-hosting claim-burn and migration race):

1. **Pre-claim locality check:** For each candidate in `candidates`, the executor checks whether `(target_kind, target_id)` currently resides on this local node (via local PVE HTTPS API cluster/node resource check). If the guest is absent, the executor skips calling `/claim` without consuming authority, letting the hosting node claim it.
2. **Atomic claim:** Only after pre-claim locality passes (and local Policy v3 allows `(action, target_kind, target_id)`), the executor calls `POST /v1/pve/requests/{request_id}/claim`.
3. **Durable local claim & post-claim locality recheck:** The executor verifies the grant, writes the durable local claim in `ClaimStore` (`PRAGMA synchronous=FULL`), and **immediately rechecks** local hosting of `(target_kind, target_id)` before invoking the backend (and again if resuming before dispatch):
   - If the target moved off this node after claim (`#133`), the executor **must not** dispatch, **must not** ask another node to execute, and **must** report `{"state": "refused", "code": "TARGET_MOVED"}`. A fresh approval is required after migration settles.
   - If the target check itself errors before dispatch starts, the executor reports `{"state": "refused", "code": "LOCALITY_CHECK_FAILED"}` (if definitively unstarted) or `{"state": "uncertain", "code": "LOCALITY_UNAVAILABLE"}` (if ambiguous).

### 1.3 State Machine, Schema Step 16, and `#200` Expiry Discrepancy Resolution

Forward-only SQLite migration step 16 in `privilege_broker/core/migrations.py` (following `docs/database.md` rules; accompanied by `tests/schemas/step-16.sql`) adds nullable columns to `broker_requests`:

- `execution_mode TEXT` (`NULL` interpreted as `'ssh'` for legacy rows; `'ssh'` or `'pull'` written on every new insert)
- `target_kind TEXT` (`NULL` interpreted as `'ct'`)
- `target_id INTEGER` (`NULL` falls back to `ct_id`)
- `proposal_json TEXT` (canonical `pve-proposal-v1` JSON for pull/parameterized requests; `NULL` for legacy `pve-operate-v1` rows)
- `arguments_digest TEXT` (SHA-256 over canonical `proposal_json` computed at pull-request creation; `NULL` for legacy `pve-operate-v1` rows. Kept strictly separate from `broker_requests.digest`, which remains the canonical request/approval display digest verified by WebAuthn in `privilege_broker/pve/service.py:672,806` and rendered in `privilege_broker/ui/view_models.py:1821,1855,1867`)
- `claimed_at INTEGER`
- `claimed_by TEXT`
- `grant_expires_at INTEGER`
- `result_verified INTEGER` (`NULL`/`0` for legacy unverified worker reports; `1` for verified executor-submitted results on `execution_mode = 'pull'`)

Partial indexes (mirrors `unifi_broker_requests`):

- `idx_broker_requests_pull_work ON broker_requests (status, claimed_at, expires_at, request_id) WHERE execution_mode = 'pull' AND claimed_at IS NULL AND status = 'approved'`
- `idx_broker_requests_pull_recover ON broker_requests (claimed_by, result_state, grant_expires_at, claimed_at, request_id) WHERE execution_mode = 'pull' AND claimed_at IS NOT NULL AND result_state IS NULL`
- `idx_broker_requests_requester_created ON broker_requests (mtls_identity, observed_source_ip, created_at DESC, request_id DESC)` (supports `#411` requester listing)
- `idx_broker_requests_pull_outcome_due ON broker_requests (grant_expires_at, request_id) WHERE execution_mode = 'pull' AND claimed_at IS NOT NULL AND outcome_unknown_at IS NULL AND (result_state IS NULL OR result_state = 'uncertain')`

**Approval lifecycle (`status`)** stays closed: `pending`, `approved`, `denied`, `expired`, `cancelled`.

**Execution lifecycle (`execution_state`)** extends `EXECUTION_STATES` in `privilege_broker/pve/service.py` with `"claimed"` (and updates `poll_after_seconds` in `privilege_broker/core/pickup.py` to return `15` for `"claimed"`). Preserving `privilege_broker/pve/service.py:221-222`, PVE does **not** emit `"executing"` because the broker cannot observe dispatch start (a lost claim reply sets `claimed_at` even though the executor never received the grant):

| Mode | Pickup / Claim | Stored result | `execution_state` | `pickup_state` | `poll_after_seconds` |
| --- | --- | --- | --- | --- | --- |
| `ssh` | `certificate_fetched = 0` | None | `not_executed` | `waiting` (if approved) / `expired_unused` / `withdrawn` / `null` | `5` (pending/waiting) / `null` |
| `ssh` | `certificate_fetched = 1` | None | `awaiting_report` | `picked_up` | `15` if `report_expected` else `null` |
| `ssh` | `certificate_fetched = 1` | Set | Reported state (`verified: false`) | `picked_up` | `null` |
| `pull` | `claimed_at IS NULL` | None | `not_executed` | `waiting` (if approved) / `expired_unused` / `withdrawn` / `null` | `5` (pending/waiting) / `null` |
| `pull` | `claimed_at IS NOT NULL`, `now < grant_expires_at` | None | `claimed` (broker recorded a claim; NOT confirmed dispatch start) | `picked_up` | `15` |
| `pull` | `claimed_at IS NOT NULL`, `now >= grant_expires_at` | None | `awaiting_report` (case opened via `unknown_outcome_job` -> `outcome_unknown_at`) | `picked_up` | `null` |
| `pull` | `claimed_at IS NOT NULL` | Set | Reported state (`verified: true`, `execution_source: "executor"`) | `picked_up` | `null` |

Note on `execution_report.verified`: for `pull` mode, `verified: true` proves the result came from the authenticated `claimed_by` executor mTLS identity bound to the claim (distinct from legacy requester-shared worker claims where `verified: false`). It does **not** constitute cryptographic attestation of hypervisor state.

**Resolution of the `#200` PVE/UniFi expiry boundary discrepancy:**

On `main` (`150a3b98`), `privilege_broker/core/pickup.py:40` (`pve_expired`) checks `expires_at < now` (valid through `expires_at` inclusive), whereas `privilege_broker/core/pickup.py:45` (`unifi_expired`) checks `now >= expires_at` (expired at `expires_at`) and `privilege_broker/unifi.py:199` uses `expires_at > ?`. `privilege_broker/pve/service.py:922,927,967,974,999,1001` likewise uses `< now` (or `< checked_at`).

This specification standardizes all validity checks on the **half-open interval `[issued_at, expires_at)`**:

- **Live / valid:** `issued_at <= now < expires_at` (SQL: `expires_at > :now`).
- **Expired:** `now >= expires_at` (SQL: `expires_at <= :now`).
- Pull-mode pickup, approval expiry, claim SQL, grant verification, recovery gate (`grant_expires_at <= :now`), and `unknown_outcome_job` ALL enforce `[issued_at, expires_at)`.
- Aligning legacy `pve_expired` and `service.py` SSH expiry checks from `<` to `<=` is tracked explicitly under `#200` so both providers share one boundary rule with targeted boundary-equality tests (`now == expires_at - 1`, `now == expires_at`, `now == expires_at + 1`).

**Atomic SQLite claim:**

Executed inside `store.transaction()` (`store.lock` + SQLite write transaction):

```sql
UPDATE broker_requests
SET claimed_at = :now,
    claimed_by = :executor,
    grant_expires_at = :grant_expires_at,
    expires_at = :grant_expires_at
WHERE request_id = :request_id
  AND execution_mode = 'pull'
  AND status = 'approved'
  AND claimed_at IS NULL
  AND COALESCE(certificate_fetched, 0) = 0
  AND expires_at > :now
```

1. Pre-check row existence, `execution_mode == 'pull'`, policy authorization (Policy v3 + `EXCLUDED_ACTIONS` + `denied_targets`), capability match against `X-PVE-Executor-Capabilities`, non-null `row["arguments_digest"]`, and recomputed `sha256(canonical_json(proposal_json)) == row["arguments_digest"]` (never conflating `row["arguments_digest"]` with `row["digest"]`, which remains the canonical request/approval display digest).
2. Execute the conditional `UPDATE` and require `cursor.rowcount == 1`; otherwise roll back and return `409` (`Code.REQUEST_STATE_CONFLICT`).
3. Append `pve_execution_claimed` audit event inside the same transaction before signing/returning the grant (if signing raises, transaction rolls back and no claim is persisted).

**Mutual exclusion and `#200` transactional approval withdrawal:**

- `fetch_certificate_gate` refuses with `409` (`Code.EXECUTION_MODE_MISMATCH`) when `execution_mode = 'pull'` and `409` (`Code.REQUEST_STATE_CONFLICT`) when `claimed_at IS NOT NULL`.
- Pull `claim` refuses with `409` (`Code.EXECUTION_MODE_MISMATCH`) when `COALESCE(execution_mode, 'ssh') != 'pull'` and `409` (`Code.REQUEST_STATE_CONFLICT`) when `COALESCE(certificate_fetched, 0) != 0`.
- Requester cancellation of `pending` requests and operator withdrawal of unclaimed `approved` requests (`status = 'cancelled'`) execute a single conditional `UPDATE` inside `store.transaction()`:
  `WHERE request_id = :id AND status = 'approved' AND claimed_at IS NULL AND COALESCE(certificate_fetched, 0) = 0 AND expires_at > :now` (for requester cancel: `status = 'pending'`). An operator ends a `pending` request with the present denial. A withdrawn request has `pickup_state = 'withdrawn'`. Until the SSH boundary is aligned, the withdrawal of an `ssh` request uses the present SSH rule (`expires_at >= :now`).
- SQLite serializes `UPDATE` statements across threads and processes, so withdrawal, SSH certificate issuance, and pull claim are mutually exclusive: at most one transitions the row and the losers get `409` (`Code.REQUEST_STATE_CONFLICT`).

### 1.4 `pve-grant-v1` Signed Grant Envelope

- Pickup window after approval in `pull` mode: `PVE_PULL_PICKUP_WINDOW_SECONDS = 90` (matches `UNIFI_PICKUP_WINDOW_SECONDS = 90`).
- Grant TTL: `PVE_GRANT_SECONDS = 90` (hard ceiling `<= 90s`). `grant_expires_at = now + 90` (capped at `row["expires_at"]` only if a legacy row has `pickup_deadline IS NULL`, mirroring `unifi.py:1802-1804`).
- Signed with the broker's existing Ed25519 `LeaseSigner` key (`core.signing.SigningKey`) over `canonical_json(grant).encode("ascii")`:

```json
{
  "schema": "pve-grant-v1",
  "request_id": "00000000-0000-4000-8000-000000000001",
  "approval_id": "00000000-0000-4000-8000-000000000001",
  "request_digest": "<64 lowercase hex sha256 from broker_requests.digest>",
  "arguments_digest": "<64 lowercase hex sha256 from broker_requests.arguments_digest>",
  "executor": "pve-node-a.example.test",
  "policy_version": 3,
  "policy_revision": null,
  "issued_at": 1798625110,
  "expires_at": 1798625200
}
```

- `policy_version` is an integer (`2` or `3`, matching the broker's loaded policy schema version), distinct from legacy `CapabilityLease.policy_version` (the string contract identifier `"pve-operate-v1"` at `privilege_broker/pve/authorization.py:51,250,265,305`). `policy_revision` is either `null` or the 64-character lowercase hex canonical policy SHA-256 digest (reserved for `#143`).
- `request_digest` carries `broker_requests.digest` (binding the WebAuthn-approved request and approval display digest), while `arguments_digest` carries `broker_requests.arguments_digest` (binding the canonical execution proposal). Both are signed together.
- Claim response body: `{"grant": <object>, "signature": "<base64 Ed25519 sig>", "proposal": <canonical proposal object>}`.
- Note: `grant_expires_at` replaces `broker_requests.expires_at` while the claim is active (matching UniFi's `expires_at` phase rule in `core/pickup.py`) so older tooling reading only `expires_at` never mistakes an ended grant for live authority.

### 1.5 Failure and Recovery Matrix

| Scenario | Broker state | Executor action | Guarantee |
| --- | --- | --- | --- |
| Claim response lost on network | `claimed_at` set, `result_state IS NULL` | Never retries `/claim` blindly; waits until `grant_expires_at <= now` and discovers `request_id` in `recover_ids` | Second grant is never minted (`409 request_state_conflict`) |
| Executor receives invalid/tampered/expired grant | Claim may exist | Fails verification (`sig`, `schema`, `executor == local_identity`, `request_id`, `request_digest` format, recomputed `arguments_digest`, `policy_version == local_policy.version`, `policy_revision` when configured/pinned for `#143`, `issued_at <= now < expires_at`, `expires_at - issued_at <= 90`, Policy v3); does **not** write `ClaimStore` execute state or dispatch | Zero unauthorized dispatch; broker opens unknown-outcome case at `grant_expires_at` |
| Guest moved between pre-claim check and post-claim recheck (`#133`) | `claimed_at` set | Does not dispatch; reports `refused` / `TARGET_MOVED` | No cross-node dispatch, no reassignment |
| Executor crashes after persisting `ClaimStore` claim, before dispatch completes, **no durable UPID** | `claimed_at` set, `result_state IS NULL` | On restart/recovery (`GET /v1/pve/requests/{id}/recovery`), finds no UPID in `ClaimStore`; reports `uncertain` / `NO_UPID_AFTER_CLAIM` | Never retried, never reassigned |
| Executor persists durable UPID before reporting, then crashes | `claimed_at` set, `result_state IS NULL` | On recovery, reads `GET /v1/pve/requests/{id}/recovery` (read-only, no new grant), queries local PVE task status/history for the stored UPID, optionally performs single-pass read-back if task exited `OK`, reports deterministic outcome (or `uncertain` if task missing/ambiguous) | Recovery never re-grants write authority or re-executes |
| Result POST response lost | Result may or may not be stored | Persists pending result in `ClaimStore`, retries identical `POST /v1/pve/requests/{id}/result` with `claimed_by` identity | Idempotent `200`, no duplicate audit event, never re-executes |
| Conflicting result submitted for same claim | First result stored | Broker updates `result_state = 'uncertain'`, `result_code = 'CONFLICTING_REPORTS'`, appends `pve_execution_result_conflict`, opens unknown-outcome case, returns `409 result_conflict` | Irreversible uncertainty; later reports cannot overwrite |
| Result submitted after `grant_expires_at` | `claimed_at` matches caller | Broker accepts late idempotent report from `claimed_by` while row exists | Reconciled outcome survives slow shutdown/restart |

### 1.6 Audit Events and Bounded-Cardinality Prometheus Metrics

New fixed event names added to `privilege_broker/core/audit.py` `EVENTS`:

- `pve_execution_claimed` (written atomically with claim commit; summary contains executor identity and `arguments_digest`, no secrets or free-form text)
- `pve_execution_result` (written once on first result for a pull claim)
- `pve_execution_result_conflict` (written on conflicting pull result; both states/codes recorded)
- Existing `approval_not_picked_up`, `pve_execution_uncertain`, and `pve_outcome_checked` are reused unchanged.

Bounded-cardinality Prometheus metrics (fixed label values only; zero `request_id`, `ct_id`, `target_id`, `executor`, `identity`, `ip`, `upid`, or `reason` labels):

- `privilege_broker_audit_events_total{event="..."}` (broker; picks up new `EVENTS` entries automatically)
- `privilege_broker_pve_claims_total{outcome="claimed|conflict|expired|refused"}` (broker)
- `privilege_broker_pve_results_total{state="succeeded|failed|refused|uncertain|conflict"}` (broker)
- `privilege_broker_component_last_call_timestamp_seconds{component="pve-executor"}` (broker, via `ComponentVersions` fixed label)
- `privilege_broker_pve_read_requests_total{action="...",outcome="ok|refused|truncated|sensitive_blocked|unavailable|limited|unverified"}` (standalone read lane metrics endpoint only; never shares broker signing keys or DB). `action` is from the closed list of `R0` and `R1` actions, or `other`, and gives the tier; `limited` is a call above the request limit, and `unverified` is a call without a verified identity

## 2. API-Only Execution Backend (`privilege-broker-pve-executor`)

- Console entry point `privilege-broker-pve-executor` packaged in the base `privilege-broker` wheel (**zero `server` extra dependencies**: stdlib + `cryptography` only).
- **Zero inbound listening ports, zero SSH.** Outbound mTLS poll loop reuses `BrokerClient` semantics (`ProxyHandler({})`, `RejectRedirects()`, pinned broker CA, client cert/key, bounded body reads).
- CLI modes:
  - Default daemon loop: polls `/v1/pve/work` at explicit configured interval, executes sequentially per node, sends `sd_notify` (`READY=1`, `WATCHDOG=1`, `STOPPING=1`) over `NOTIFY_SOCKET` using stdlib `socket` (`AF_UNIX`, `SOCK_DGRAM`) when present.
  - `--once`: executes at most one poll/recovery/result cycle and exits.
  - `--check`: side-effect-free validation of configuration, Policy v3, `0600` regular-file token permissions, broker mTLS/CA files, pinned broker lease public key, local `ClaimStore` opened via read-only copy-in-memory pattern (never creates or mutates DB), and local PVE API connectivity check (read-only node identity probe; never claims, executes, or writes).
- Local `ClaimStore`: SQLite WAL with `PRAGMA synchronous=FULL`, local non-NFS path only (`0700` dir, `0600` file), keyed by `request_id`, storing `arguments_digest`, `executor`, `issued_at`, `expires_at`, `state` (`CLAIMED`, `DISPATCHING`, `SUCCEEDED`, `FAILED`, `REFUSED`, `UNCERTAIN`), `upid`, `result_code`, and `report_delivered`.
- **Single backend (`api`):** connects exclusively to `https://127.0.0.1:8006/api2/json` (loopback HTTPS only, pinned local node CA/cert, redirects refused, `ProxyHandler({})`) using a deployer-provided least-privilege PVE API token read from a regular `0600` file (never passed in argv, env value, or logs). Calls fixed typed endpoints per action, persists the returned UPID to `ClaimStore` immediately before polling, performs bounded polling of `/nodes/{node}/tasks/{upid}/status`, and runs a single-pass read-back check where safe (e.g. confirming guest power status or snapshot existence after exit `OK`). No `sudo pct` parity backend is implemented in the pull executor; migration rollback uses `PVE_BROKER_EXECUTION_MODE=ssh` on the existing SSH worker and dispatcher until they are retired.

## 3. Non-SSH Broker Mode and Direct-mTLS Go MCP (`#397`, `#102`, `#411`)

- Environment switch: `PVE_BROKER_EXECUTION_MODE=pull|ssh` (default `ssh` to preserve existing deployments). Any other value fails closed at startup (`read_settings()`).
- Behavior in `pull` mode:
  - `POST /v1/broker/requests` omits `ssh_public_key` (supplies `target_kind`/`target_id` or `ct_id`, `action`, `reason`, `requester`, optional `params`/`pre_state_digest`). If a caller submits `ssh_public_key` in `pull` mode, the broker refuses with `422` (`Code.INVALID_REQUEST`) to prevent mode confusion. Stored `ssh_public_key` and `ssh_fingerprint` are `""` on pull rows; `execution_mode` is persisted as `'pull'`.
  - `POST /v1/broker/requests/{request_id}/certificate` and `GET /v1/broker/requests/{request_id}/lease` refuse pull rows deterministically with `409` (`Code.EXECUTION_MODE_MISMATCH`).
  - `read_settings()` does **not** require `PVE_BROKER_CA_KEY_PATH`, `PVE_BROKER_CERT_SOURCE`, or `ssh-keygen`.
  - `/ready` reports `"certificate_authority": "not_required"` and `"temporary_directory": "not_required"` (unless another active check needs temp writes).
  - Existing rows retain their persisted `execution_mode` (`NULL` -> `'ssh'`). Upgrade/rollback never reinterprets a row's execution mode. Before toggling from `ssh` to `pull`, operators confirm zero pending/unpicked approvals via `privilege-broker-state in-progress --database FILE` (which stops counting a PVE row once `certificate_fetched = 1`, per `privilege_broker/core/state_command.py:68-72` and `docs/database.md:88`), then separately wait out the maximum SSH lease/certificate window (`<= 300s` lease, `<= 120s` certificate) and verify no active worker dispatches or unexamined unreported post-pickup SSH rows (`certificate_fetched = 1 AND result_state IS NULL`) remain.
- **Requester listing (`#411`):** `GET /v1/broker/requests` mirrors `GET /v1/unifi/requests`: mTLS requester-only, scoped strictly to `(mtls_identity, observed_source_ip)`, optional effective-status filter, bounded `limit` (default 20, max 100), newest-first using `idx_broker_requests_requester_created`, non-secret summary fields only (`request_id`, `action`, `target_kind`, `target_id`, `execution_mode`, `status`, `execution_state`, `pickup_state`, `created_at`, `expires_at`, `pickup_deadline`).
- **Legacy Python bridge (`ssh` mode only):** `privilege-broker-bridge` receives no stateless `pull` mode and remains forced-command SSH mode only until retirement. In `pull` mode, the Go MCP server calls the broker directly over mTLS instead of shelling out through a stateless Python bridge.
- **Go MCP server (`mcp-server/`):**
  - Retains stdio command mode for legacy `ssh` backward compatibility and adds a **direct mTLS stdio broker client mode** (explicit `broker_url`, `cert_path`, `key_path`, `ca_path`, `ProxyURL: nil`, `CheckRedirect` returning error).
  - Remote HTTP/mTLS network placement is deferred (stdio only in Wave 1). Any future remote network listener MUST remain off by default and refuse startup unless TLS + verified client authentication (e.g. mTLS) are configured; an unauthenticated remote mutation listener can never start.
  - Every tool declares explicit MCP `ToolAnnotations` (`ReadOnlyHint`, `DestructiveHint`, `IdempotentHint`, `OpenWorldHint`).
  - Closed machine-readable failure outcomes (`refused`, `not_sent`, `uncertain`, `#102`) accompany sanitized single-line messages (using `visible_text` rules).
  - Never exposes approve, deny, cancel-other, claim, grant, certificate, key, or executor-result tools.

## 4. Policy v3 Schema and Versioned Proposals (`#394`, `#400`–`#404`, `#412`)

### 4.1 Closed Policy v3 Structure

```json
{
  "version": 3,
  "denied_targets": {
    "ct": [7099],
    "vm": [8099]
  },
  "mutations": {
    "ct": {
      "ct.start": [7001, 7002],
      "ct.stop": [7001],
      "ct.reboot": [7001, 7002],
      "ct.shutdown": [7001],
      "ct.snapshot": [7001],
      "ct.snapshot_prune": [7001]
    },
    "vm": {
      "vm.start": [8001],
      "vm.stop": [8001],
      "vm.reboot": [8001],
      "vm.shutdown": [8001],
      "vm.snapshot": [8001],
      "vm.snapshot_prune": [8001]
    }
  },
  "reads": {
    "ct": {
      "ct.logs": [7001],
      "ct.docker_logs": [7001],
      "ct.service_status": [7001],
      "backup.verify": [7001],
      "backup.app_status": [7001]
    },
    "vm": {},
    "host_units": ["pveproxy.service", "pvedaemon.service"]
  },
  "limits": {
    "snapshot_retention_days": 7,
    "max_read_lines": 500,
    "max_read_line_chars": 2000,
    "max_diagnostic_bytes": 65536,
    "max_inventory_bytes": 262144,
    "read_timeout_seconds": 30,
    "backup_verify_timeout_seconds": 240
  }
}
```

Loader invariants enforced in one canonical module (`privilege_broker/pve/common.py`) shared by broker, executor, read lane, and the offline policy comparator (`#412`):

- Exact closed top-level keys: `{"version", "denied_targets", "mutations", "reads", "limits"}`.
- `denied_targets` has exact keys `{"ct", "vm"}` with lists of strict positive ints (`type(v) is int and v >= 1`, rejecting booleans).
- **Precedence & overlap refusal:** `denied_targets` always wins. At load time, ANY overlap between `denied_targets.ct` and ANY grant in `mutations.ct` or `reads.ct`, OR between `denied_targets.vm` and ANY grant in `mutations.vm` or `reads.vm`, raises `PolicyError` and fails closed.
- `mutations` separates `ct` and `vm` namespaces; every key in `mutations.ct` MUST be an admitted `ct.*` action and every key in `mutations.vm` MUST be an admitted `vm.*` action. Any action in `EXCLUDED_ACTIONS` or unknown action fails closed.
- `reads` has exact keys `{"ct", "vm", "host_units"}`. Only R1 read actions are allowed in `reads.ct` / `reads.vm`. `host_units` is a list of strict systemd unit names (`^[A-Za-z0-9_.@-]+\.(?:service|timer|socket)$`, no globs, no path separators, no denied auth/sshd units such as `sshd.service`, `ssh.service`, `systemd-logind.service`).
- `limits` has exact closed keys, all strict positive integers (booleans rejected), capped at hard ceilings: `max_read_lines <= 500`, `max_read_line_chars <= 2000`, `max_diagnostic_bytes <= 65536`, `max_inventory_bytes <= 262144`, `read_timeout_seconds <= 30`, `backup_verify_timeout_seconds <= 240`. Deployers may tighten caps downward, never loosen above hard ceilings.
- **Backward-compatible v2 loading:** `load_policy()` continues to accept `version: 2` (`{"version": 2, "grants", "snapshot_retention_days"}`) producing identical `ct.*` mutation decisions, empty `vm` mutations, empty `denied_targets`, and **zero implicit read grants**.
- **Policy revision (`#143`):** the SHA-256 digest of the canonicalized loaded policy JSON is exposed separately as `policy_revision` for audit/observability and is distinct from schema `version` (`2` or `3`).

### 4.2 Permanent `EXCLUDED_ACTIONS`

Hard-coded in `privilege_broker/pve/authorization.py`, enforced by `load_policy()`, broker request creation, `claim`, and executor dispatch — ungrantable regardless of policy file contents:

- `ct.exec`, `ct.enter`, `ct.push`, `ct.pull`, `vm.guest_exec`
- `ct.destroy`, `ct.purge`, `vm.destroy`, `vm.purge`
- `security.revoke`, `security.reconfigure`
- IAM, ACL, and token mutations: `iam.create`, `iam.update`, `iam.delete`, `acl.modify`, `token.create`, `token.revoke`, and any action name prefixed `iam.`, `acl.`, `token.`, or `access.`

### 4.3 `pve-proposal-v1` Parameterized Mutation Envelope (Wave 3, `#400`–`#404` — deferred)

> Deferred until Wave 1 pull execution is runtime-verified and legacy SSH execution is retired.

Parameterized actions (beyond simple lifecycle ops) use a closed versioned union:

```json
{
  "schema": "pve-proposal-v1",
  "action": "ct.snapshot",
  "target_kind": "ct",
  "target_id": 7001,
  "params": {},
  "pre_state_digest": "<64 lowercase hex sha256>"
}
```

- `target_kind` is `"ct"`, `"vm"`, or (for separately reviewed Wave 3 node ops `#404`) `"node"`.
- `params` is validated against a closed per-action strict schema (no raw CLI flags, shell strings, or extra keys).
- `pre_state_digest` binds the canonical pre-mutation structural state digest observed before operator approval. When present, the executor recomputes the pre-state digest locally before invoking the backend and refuses with `refused` / `PRE_STATE_MISMATCH` if drift occurred (preventing stale-approval overwrite).
- Canonical `arguments_digest` for `pull` requests is `sha256(canonical_json(proposal))`, persisted in `broker_requests.arguments_digest` — distinct from `broker_requests.digest` (the canonical request/approval display digest). Legacy `ssh` requests keep `pve-operate-v1` `execution_arguments_digest(action, ct_id, version)` unchanged.

## 5. Standalone Non-SSH Typed Read Lane (`#398`, `#399` — Wave 2 deferred beyond R0 metadata)

> Diagnostic R1 reads and the Go Read MCP (`#399`) are deferred until Wave 1 pull execution is runtime-verified and legacy SSH execution is retired; the R0 metadata service remains on `main`.

### 5.1 Structural Non-Mutation Isolation

- Separate process and console entry point: `privilege-broker-pve-read` (base package + read HTTP dependency set if needed, zero signing/WebAuthn dependencies).
- Separate listener and URL prefix: `/v1/pve/reads`.
- Separate read-only PVE credential: `0600` token file scoped strictly to `PVEAuditor` (or narrower read-only audit privileges), zero write roles.
- Separate payload-free read audit sink (append-only JSONL or isolated SQLite DB recording timestamp, verified requester identity, action, `target_kind`, `target_id`, `risk_tier`, `outcome`, `truncated`, `omitted_bytes`, `duration_ms` — **never** returned payload text, **never** mixed into `broker_audit_events`).
- Static AST/import-boundary test in CI verifies that `privilege_broker/pve/read_*.py` never imports `privilege_broker.core.signing`, `privilege_broker.core.ceremony`, `privilege_broker.pve.service`, `privilege_broker.pve.dispatcher`, `webauthn`, `LeaseSigner`, `LeaseFactory`, `CaCertificateSigner`, `CertificateCommandBuilder`, `ClaimStore`, or references `execution_state`.

### 5.2 Four-Tier Risk Model

| Tier | Scope | Authorization |
| --- | --- | --- |
| `R0` | Structural metadata (node health summary, guest list/ID/kind/name/status/node/tags/lock/uptime/resource counts, structural guest configuration, snapshot name/time/parent, storage summary, backup metadata list, task type/time/guest ID/closed status word) | Authenticated read requester; excludes `denied_targets` detail; allowlisted structural keys only (drops `description`, `hookscript`, cloud-init `cipassword`/`sshkeys`/`user`/`custom`, notes, env) |
| `R1` | Operational/diagnostic reads: `ct.logs`, `ct.docker_logs`, `ct.service_status` (fixed non-env systemd properties only: `ActiveState`, `SubState`, `UnitFileState`, `MainPID`, `NRestarts`, `ActiveEnterTimestamp`, `ExecMainStatus`, `LoadState`), `host.logs` (Policy v3 `host_units` only), `backup.verify` (`zstd -t` verdict/exit code only), `backup.app_status` (`<= 1 KiB` allowlisted status file) | Authenticated read requester + explicit Policy v3 `reads` per-target grant (or `host_units`) + absent from `denied_targets` |
| `R2` | Reserved/out-of-scope sensitive reads | Not implemented; refused |
| `R3` | Permanently excluded: `ct.exec`, arbitrary file/archive reads, `systemctl show -p Environment`/`EnvironmentFiles`, raw host auth/sshd/audit logs, admin-key SSH probes, guest secret/config-blob fields | Hard-excluded in code regardless of policy |

Primary secret protection is **typed classification + allowlisted fields + Policy v3 `denied_targets` and per-target grants** — not regex redaction.

### 5.3 `pve-read.v1` Output Envelope, Sanitization, and Tripwire

```json
{
  "schema": "pve-read.v1",
  "action": "ct.logs",
  "target_kind": "ct",
  "target_id": 7001,
  "node": "pve-a.example.test",
  "observed_at": 1798625110,
  "risk_tier": "R1",
  "truncated": false,
  "omitted_bytes": 0,
  "omitted_lines": 0,
  "untrusted_output": true,
  "data": {}
}
```

- Pre-serialization hard caps (enforced while streaming/collecting, before JSON serialization): `<= 500` lines, `<= 2000` chars/line, `<= 64 KiB` diagnostics (`R1`), `<= 256 KiB` inventory (`R0`), `<= 1 KiB` `backup.app_status`, `<= 30s` diagnostic timeout (`<= 240s` `backup.verify`).
- Hidden/control/bidi sanitization: reuses `privilege_broker/core/text.py` (`visible_text`, which already maps `Cc`, `Cf` including bidi isolates/overrides, `Cn`, `Co`, `Cs`, `Zl`, `Zp`, `Zs`, blank chars, and marker brackets to `⟦U+XXXX⟧`). Because `visible_text` escapes `\n` and `\t` (`Cc`), Wave 2 adds an explicit multiline-safe helper beside `visible_text` in `core/text.py` that preserves only `\n` and `\t` for log payloads while keeping existing `visible_text` behavior unchanged for approver displays.
- Secondary credential-envelope tripwire (defense-in-depth, fail-closed): scans the capped serialized output for known credential envelopes (PEM private-key blocks, bearer/JWT headers, well-known token prefixes, `Authorization:` / `Cookie:` / secret env assignments). Any match discards the payload entirely, logs a payload-free `sensitive_blocked` audit record, and returns `PVE_READ_SENSITIVE_BLOCKED`.

### 5.4 Mode-Separated Go Read MCP (`#399`)

- Separate binary or strict `--mode=read` startup mode offering only typed R0/R1 read tools and **zero** mutation tools.
- Startup fails closed if any mutation configuration (mutation broker URL, mutation mTLS cert/key, bridge command, or mutation flags/env vars) is supplied.
- Explicit `ToolAnnotations`: `ReadOnlyHint: true`, `DestructiveHint: false`, `IdempotentHint: true`, `OpenWorldHint: false`.
- Server instructions explicitly declare all returned output as untrusted operational data, never instructions.
- Closed error codes: `PVE_READ_REFUSED`, `PVE_READ_UNAVAILABLE`, `PVE_READ_TRUNCATED` (returned when structured inventory exceeds cap without safe partial serialization, or when caller disallows truncation), `PVE_READ_SENSITIVE_BLOCKED`. Bounded log slices that fit the envelope return `pve-read.v1` with `truncated: true`, `omitted_bytes`, and `omitted_lines`.

## 6. Threat Model and Trust Limits

| Threat | Mitigation | Residual risk / limit |
| --- | --- | --- |
| Controller / requester compromise | Disjoint mTLS identities; cannot hit `/v1/pve/*`, approve requests, supply identity in body, read `R3`, or obtain SSH certs in `pull` mode | Compromised requester can submit noisy pending requests within rate/pending limits and read permitted `R0`/`R1` data |
| Broker compromise | Executor independently verifies Policy v3, `denied_targets`, `EXCLUDED_ACTIONS`, and locality; read lane is separate process/token/sink | Broker holds the Ed25519 grant signing key; a compromised broker can mint grants for targets allowed by the executor's Policy v3 (without an independent hardware approval attestation at the node) |
| Node-executor compromise | Blast radius confined to one node, one local PVE token, and its own claims; cannot approve, sign grants, affect other nodes, or tamper with `broker_audit_events` | Compromised executor can report false results (`verified: true` proves authenticated executor identity, not hypervisor honesty) and misuse its local PVE token |
| Cross-node guest migration race (`#133`) | Pre-claim locality check -> single-executor atomic broker claim -> durable `ClaimStore` -> post-claim locality recheck -> `TARGET_MOVED` refusal without retry/reassignment | Operator must re-request and re-approve once guest placement stabilizes |
| Untrusted read output / prompt injection | `untrusted_output: true`, `visible_text` / bidi sanitization, pre-serialization caps, credential-envelope tripwire, MCP untrusted-data instructions, separate read MCP process | Downstream LLM clients must still treat tool output as inert data |
| Operator-visible trust limit (`#141`) | WebAuthn assertion binds canonical digest and `pre_state_digest` (Wave 3) | Executor verifies the grant signature and digest, **not** what the operator's browser visually rendered. For high-impact Wave 3 node operations (`#404`), that display-trust gap MUST be explicitly shown in the approval UX and separately reviewed before enabling |

## 7. Upgrade, Dual-Mode Coexistence, Drain, and Rollback

Database migrations remain strictly forward-only (`docs/database.md`).

1. **Schema step 16 (additive, nullable):** stop the broker service first (`docs/database.md:23-35`), then take and verify a pre-upgrade backup using `privilege-broker-state backup --database "$PVE_BROKER_DATABASE" > "$backup.part" && sync "$backup.part" && mv "$backup.part" "$backup" && sync .` (under `umask 077`, per `docs/database.md:82-83,94-99`). Record the backup timestamp and release version, then start the broker release containing step 16 with default `PVE_BROKER_EXECUTION_MODE=ssh`. All existing rows have `execution_mode = NULL` (interpreted as `'ssh'`). Earlier step-15 releases refuse a schema-16 database at startup per `operation-authorization`.
2. **Policy v3 & Read Lane (independent):** validate Policy v3 via canonical loader and offline comparator (`#412`) confirming identical `ct.*` mutation decisions against v2 and zero unintended grants. Deploy `privilege-broker-pve-read` and Go Read MCP independently with read-only PVE tokens.
3. **Drain & pull cutover:** run `privilege-broker-state in-progress --database FILE` until zero `pending` or unpicked `approved` requests remain. Because `in-progress` stops counting a PVE row once `certificate_fetched = 1` (`privilege_broker/core/state_command.py:68-72`, `docs/database.md:88`), it does **not** prove post-pickup SSH execution has finished; separately wait at least the maximum SSH lease window (`300s`; certificate TTL is `120s`), confirm no active worker SSH dispatches remain on the worker host (no in-flight `input/` files or running dispatch), and inspect any unreported post-pickup SSH rows (`COALESCE(execution_mode, 'ssh') = 'ssh' AND certificate_fetched = 1 AND result_state IS NULL`) before disabling legacy SSH components. Deploy `privilege-broker-pve-executor` on target node(s), pass `--check`, switch broker to `PVE_BROKER_EXECUTION_MODE=pull` (without requiring `PVE_BROKER_CA_KEY_PATH` / `PVE_BROKER_CERT_SOURCE` / `ssh-keygen`), confirm `/ready` reports `certificate_authority: "not_required"`. Existing historical `ssh` rows remain readable and auditable with `verified: false`.
4. **Go MCP cutover:** switch Go MCP directly to mTLS stdio mode. Retire the Python bridge, worker, node SSH forced-command wrappers, `sudoers`, and CA key material only after separate runtime acceptance evidence passes.
5. **Rollback — two strictly separate procedures:**
   - **(a) Pre-write binary rollback (zero post-backup writes only):** permitted **only** if the upgraded schema-16 service has not processed traffic since the step-1 backup (zero post-backup writes, including decisions, approvals, certificates, pull claims, passkey/admin changes, and ended sessions). Stop the service, move the database plus `-wal` and `-shm` aside as evidence, restore the pre-upgrade backup (`docs/database.md:395-428`), run `privilege-broker-audit verify` if audit export is enabled, and wait at least 5 minutes past the backup timestamp before starting the step-15 release. Never manually downgrade `user_version`.
   - **(b) Post-canary / post-cutover operational rollback:** **never** restore a pre-upgrade backup after any post-backup writes or pull claims have occurred — restoring deletes post-backup rows, audit records, and revocations, and can resurrect previously picked-up authority (`docs/database.md:395-408`). Instead, keep the schema-16 binary running, stop accepting new `pull` requests (let in-flight claims finish or pass `grant_expires_at` and record operator checks for any `uncertain` cases), switch `PVE_BROKER_EXECUTION_MODE=ssh`, restore `PVE_BROKER_CA_KEY_PATH` and `PVE_BROKER_CERT_SOURCE` (kept offline during canary), stop `privilege-broker-pve-executor`, and re-enable the legacy worker/bridge SSH config. Historical `pull` rows remain `execution_mode = 'pull'` and are **never** reinterpreted as `ssh` or eligible for SSH certificates. Any disaster recovery follows `docs/database.md:395-428`.
