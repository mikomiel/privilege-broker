## Wave 0: OpenSpec Architecture Freeze (`#393`)

- [x] 0.1 Author `.openspec.yaml`, `proposal.md`, `design.md`, `tasks.md`, and spec deltas (`pve-execution`, `operation-authorization`, `agent-api`, `pve-read-lane`) under `openspec/changes/pve-non-ssh-execution-and-read-lane/`.
- [x] 0.2 Verify public-content rules (`scripts/check_estate_identifiers.py`), whitespace (`git diff --check`), and ordinary-path preflight (`gh-preflight`).
- [x] 0.3 Run required GitHub checks (`checks`, `public-content`, `dependency-review`), obtain independent review with `Reviewed-Head: <full SHA>`, and merge Wave 0 before starting Wave 1 implementation. ([Issue #393](https://github.com/mikomiel/privilege-broker/issues/393))

> Evidence discipline: ticking a task marks only the stage named in its section (`source_present`, `merged`, `deployed`, or `runtime_verified`). Source tests never prove deployment or runtime acceptance.

## Wave 1: Policy v3, Pull Protocol, and Executor

### 1.1 Policy v3, Canonical Loader, and Permanent Exclusions (`#394`, `#412`)

- [x] 1.1.1 Implement Policy `version: 3` schema (`version`, `denied_targets`, `mutations`, `reads`, `limits`) with load-time overlap failure, strict positive-int checks rejecting booleans, hard limit ceilings, and backward-compatible `version: 2` loading with zero implicit read grants in `privilege_broker/pve/common.py`. ([Issue #394](https://github.com/mikomiel/privilege-broker/issues/394))
- [x] 1.1.2 Expand `EXCLUDED_ACTIONS` in `privilege_broker/pve/authorization.py` to cover `ct.exec`, `ct.enter`, `ct.push`, `ct.pull`, `vm.guest_exec`, `ct.destroy`, `ct.purge`, `vm.destroy`, `vm.purge`, `security.revoke`, `security.reconfigure`, and IAM/ACL/token mutations. ([Issue #394](https://github.com/mikomiel/privilege-broker/issues/394))
- [x] 1.1.3 Add offline policy comparator reusing the single canonical loader and expose canonical `policy_revision` hash distinct from schema `version` (`#143`). ([Issue #412](https://github.com/mikomiel/privilege-broker/issues/412))
- [x] 1.1.4 Add unit tests covering overlap rejection, boolean rejection, ceiling enforcement, v2/v3 parity, and `EXCLUDED_ACTIONS` refusal. ([Issue #394](https://github.com/mikomiel/privilege-broker/issues/394))
- [x] 1.1.5 Gate: public-content scan (`check_estate_identifiers.py` + Gitleaks), exact-head CI, and independent review with `Reviewed-Head:`. ([Issue #394](https://github.com/mikomiel/privilege-broker/issues/394))

### 1.2 Expiry Alignment, Schema Step 16, and Atomic Claim Layer (`#200`, `#395`, `#133`)

- [x] 1.2.1 Resolve the PVE/UniFi expiry boundary discrepancy by standardizing pull-mode checks (and coordinated PVE boundary alignment) on `[issued_at, expires_at)` (`now >= expires_at` is expired) with `now == expires_at - 1`, `expires_at`, `expires_at + 1` tests. ([Issue #200](https://github.com/mikomiel/privilege-broker/issues/200))
- [x] 1.2.2 Append forward-only SQLite migration step 16 in `privilege_broker/core/migrations.py` (`execution_mode`, `target_kind`, `target_id`, `proposal_json`, `arguments_digest`, `claimed_at`, `claimed_by`, `grant_expires_at`, `result_verified`, and partial indexes) plus `tests/schemas/step-16.sql`; document step-15 compatibility in `docs/database.md`. ([Issue #395](https://github.com/mikomiel/privilege-broker/issues/395))
- [x] 1.2.3 Add `Code.EXECUTION_MODE_MISMATCH`, `"claimed"` to `EXECUTION_STATES` in `pve/service.py` (with `poll_after_seconds` support in `core/pickup.py`), `pve_execution_claimed`, `pve_execution_result`, `pve_execution_result_conflict` to `core/audit.py`, `pve-executor` component tracking to `core/version.py` (including `_LABELS`), and bounded-cardinality Prometheus counters to `core/metrics.py`. ([Issue #395](https://github.com/mikomiel/privilege-broker/issues/395))
- [x] 1.2.4 Implement disjoint `PVE_BROKER_EXECUTORS_JSON` validation, `/v1/pve/work` (with `X-PVE-Executor-Capabilities` filtering and minimal descriptors), atomic `/claim` (verifying `row["arguments_digest"]` separately from `row["digest"]`) issuing Ed25519 `pve-grant-v1` (`request_digest`, `arguments_digest`, `policy_version`, optional `policy_revision`, `TTL <= 90s`), mutual exclusion with SSH cert issuance, transactional `#200` approval withdrawal, read-only `/recovery`, and idempotent verified `/result`. ([Issue #395](https://github.com/mikomiel/privilege-broker/issues/395))
- [x] 1.2.5 Add concurrency, crash/lost-reply, requester-refusal, wrong-executor, conflict-result, and late-result tests (no real PVE calls). ([Issue #395](https://github.com/mikomiel/privilege-broker/issues/395))
- [x] 1.2.6 Gate: public-content scan, exact-head CI, and independent review with `Reviewed-Head:`. ([Issue #395](https://github.com/mikomiel/privilege-broker/issues/395))

### 1.3 API-Only `privilege-broker-pve-executor` (`#396`, `#133`, `#278`)

- [x] 1.3.1 Implement base-package-only `privilege-broker-pve-executor` (stdlib + `cryptography`, zero `server` extra) with outbound mTLS poll loop, pinned broker CA, redirect refusal, `--once`, side-effect-free `--check` (does not modify the original DB; `DurableStore.copy_in_memory()` writes a private temporary copy for an existing WAL DB), and stdlib `sd_notify`. ([Issue #396](https://github.com/mikomiel/privilege-broker/issues/396))
- [x] 1.3.2 Implement `pve-grant-v1` verification, local Policy v3 check, pre-claim locality check, durable local `ClaimStore` (`PRAGMA synchronous=FULL`, `upid` column), post-claim locality recheck (`TARGET_MOVED`), and read-only UPID reconciliation via `/recovery`. ([Issue #396](https://github.com/mikomiel/privilege-broker/issues/396))
- [x] 1.3.3 Implement local PVE HTTPS API backend (`https://127.0.0.1:8006/api2/json`, pinned cert, `0600` token file, typed endpoint allowlist, bounded UPID polling, single-pass read-back). No `sudo pct` parity backend; rollback stays on `PVE_BROKER_EXECUTION_MODE=ssh` with legacy SSH components. ([Issue #396](https://github.com/mikomiel/privilege-broker/issues/396))
- [x] 1.3.4 Add unit/mock-HTTPS tests covering lost claim response, moved guest after claim, crash with/without durable UPID, token permission refusal, redirect refusal, `--check` non-mutation, and base-wheel import check without `server` extra. ([Issue #396](https://github.com/mikomiel/privilege-broker/issues/396))
- [x] 1.3.5 Gate: public-content scan, exact-head CI, and independent review with `Reviewed-Head:`. ([Issue #396](https://github.com/mikomiel/privilege-broker/issues/396))

### 1.4 Non-SSH Broker Mode, Requester Listing, and Direct-mTLS Go MCP (`#397`, `#102`, `#411`)

> Simplified scope: stateless Python bridge `pull` mode is dropped and remote HTTP/mTLS MCP listeners are deferred; Go MCP speaks direct mTLS over stdio in `pull` mode.

- [x] 1.4.1 Add `PVE_BROKER_EXECUTION_MODE=pull|ssh` (default `ssh`), keyless `POST /v1/broker/requests` in `pull` mode, `409 execution_mode_mismatch` on SSH cert/lease routes for pull rows, optional CA settings in `pull` mode, and `/ready` `certificate_authority: "not_required"`. ([Issue #397](https://github.com/mikomiel/privilege-broker/issues/397))
- [x] 1.4.2 Implement requester listing `GET /v1/broker/requests` scoped to `(mtls_identity, observed_source_ip)` with bounded limit, effective-status filter, and non-secret summary fields. ([Issue #411](https://github.com/mikomiel/privilege-broker/issues/411))
- [x] 1.4.3 Update Go `mcp-server/` with direct mTLS stdio broker client mode, explicit `ToolAnnotations`, closed failure outcomes (`refused`, `not_sent`, `uncertain`, `#102`), and requester listing tool (retaining legacy stdio command mode for `ssh` backward compatibility until retirement). ([Issue #397](https://github.com/mikomiel/privilege-broker/issues/397))
- [x] 1.4.4 Gate: public-content scan, exact-head CI (Python + Go), and independent review with `Reviewed-Head:`. ([Issue #397](https://github.com/mikomiel/privilege-broker/issues/397))

## Wave 2: Standalone Non-SSH Typed Read Lane (`#398`, `#399`) (Deferred — parked until Wave 1 pull mode is runtime-verified)

- [x] 2.1 Add multiline-safe sanitization helper beside `visible_text` in `privilege_broker/core/text.py` (preserving `\n`/`\t` only for log payloads while escaping control/zero-width/bidi/marker characters; keeping `visible_text` unchanged). ([Issue #398](https://github.com/mikomiel/privilege-broker/issues/398))
- [x] 2.2 Implement standalone `privilege-broker-pve-read` (`/v1/pve/reads`), read-only `PVEAuditor` token reader, separate payload-free read audit sink, and separate read-lane Prometheus counter. ([Issue #398](https://github.com/mikomiel/privilege-broker/issues/398))
- [ ] 2.3 Implement typed `R0` PVE API readers (allowlisted structural keys only, dropping `description`, `hookscript`, cloud-init secrets) and non-SSH bounded `R1` diagnostic collectors (`ct.logs`, `ct.docker_logs`, `ct.service_status` fixed non-env properties, `host.logs` Policy v3 `host_units`, `backup.verify` `zstd -t` verdict, `backup.app_status` `<= 1 KiB`). ([Issue #398](https://github.com/mikomiel/privilege-broker/issues/398))
- [ ] 2.4 Implement `pve-read.v1` envelope, pre-serialization hard caps (`<= 500` lines, `<= 2000` chars/line, `<= 64 KiB` diagnostics, `<= 256 KiB` inventory, `<= 30s` / `240s` verify timeouts), fail-closed secondary credential-envelope tripwire (`PVE_READ_SENSITIVE_BLOCKED`), and static AST/import-boundary CI test proving zero signing/WebAuthn/lease/SSH/`execution_state` imports. ([Issue #398](https://github.com/mikomiel/privilege-broker/issues/398))
- [ ] 2.5 Implement mode-separated Go Read MCP with zero mutation tools, fail-closed refusal of mutation config, explicit `ToolAnnotations`, untrusted-output instructions, and closed error codes (`PVE_READ_REFUSED`, `PVE_READ_UNAVAILABLE`, `PVE_READ_TRUNCATED`, `PVE_READ_SENSITIVE_BLOCKED`). ([Issue #399](https://github.com/mikomiel/privilege-broker/issues/399))
- [ ] 2.6 Gate: public-content scan, exact-head CI (Python + Go + import-boundary test), and independent review with `Reviewed-Head:`. ([Issue #398](https://github.com/mikomiel/privilege-broker/issues/398))

## Wave 3: Parameterized `pve-proposal-v1` Operations (`#400`–`#404`, `#141`) (Deferred — parked until Wave 1 pull mode is runtime-verified)

- [ ] 3.1 Land canonical `pve-proposal-v1` envelope validation, closed per-action parameter schemas, and `pre_state_digest` verification (executor refusal `PRE_STATE_MISMATCH` on drift). ([Issue #400](https://github.com/mikomiel/privilege-broker/issues/400))
- [ ] 3.2 Slice `#400`–`#403` into sequential PRs (one cohesive action family per PR) with broker, executor, Policy v3, approval-display diff, and refusal tests. ([Issue #400](https://github.com/mikomiel/privilege-broker/issues/400))
- [ ] 3.3 Before enabling high-impact node operations, complete separate threat/UX review explicitly documenting `#141` operator-visible trust limits (executor cannot attest browser display rendering) and requiring explicit authorization. ([Issue #404](https://github.com/mikomiel/privilege-broker/issues/404))
- [ ] 3.4 Gate per PR: public-content scan, exact-head CI, and independent review with `Reviewed-Head:`. ([Issue #400](https://github.com/mikomiel/privilege-broker/issues/400))

## Consumer Cutover (Separate Operator Authorization Required)

- [ ] C.1 Stop the broker service first (`docs/database.md:23-35`), then take and verify a pre-upgrade SQLite backup using `privilege-broker-state backup --database FILE` with the atomic redirection procedure from `docs/database.md:94-99` (`umask 077`, write to `"$backup.part"`, `sync "$backup.part"`, `mv "$backup.part" "$backup"`, `sync .`) and record the backup timestamp and release version. Before cutting over from `ssh` to `pull`, confirm zero `pending` or unpicked `approved` requests via `privilege-broker-state in-progress --database FILE` (which stops counting a PVE row once `certificate_fetched = 1`), and separately drain post-pickup SSH execution: wait at least the maximum SSH lease window (`300s`; certificate TTL `120s`), confirm zero active worker SSH dispatches, and inspect any unreported post-pickup SSH rows (`COALESCE(execution_mode, 'ssh') = 'ssh' AND certificate_fetched = 1 AND result_state IS NULL`) before disabling legacy SSH components. ([Issue #395](https://github.com/mikomiel/privilege-broker/issues/395))
- [ ] C.2 Compare live Policy v2 against proposed Policy v3 via the offline comparator and verify identical `ct.*` mutation decisions and explicit `denied_targets`/`reads`/`host_units`. ([Issue #412](https://github.com/mikomiel/privilege-broker/issues/412))
- [ ] C.3 Deploy broker at schema step 16 with `PVE_BROKER_EXECUTION_MODE=ssh`; verify health/readiness and confirm backup-restore rollback is permitted **only** if zero post-backup writes occurred (post-write rollback keeps schema 16 running and toggles `PVE_BROKER_EXECUTION_MODE=ssh`; never restore a pre-upgrade backup after post-backup writes or pull claims, per `docs/database.md:395-408`). ([Issue #395](https://github.com/mikomiel/privilege-broker/issues/395))
- [ ] C.4 (Deferred — parked until Wave 1 pull mode is runtime-verified) Deploy `privilege-broker-pve-read` + Go Read MCP with read-only `PVEAuditor` tokens; verify payload-free read audit sink isolation. ([Issue #398](https://github.com/mikomiel/privilege-broker/issues/398))
- [ ] C.5 Deploy `privilege-broker-pve-executor` with `0600` token file and run `--check` cleanly before enabling `PVE_BROKER_EXECUTION_MODE=pull`. ([Issue #396](https://github.com/mikomiel/privilege-broker/issues/396))
- [ ] C.6 Switch broker to `PVE_BROKER_EXECUTION_MODE=pull` and Go MCP to direct mTLS stdio mode; keep legacy SSH rollback artifacts offline until runtime acceptance finishes. ([Issue #397](https://github.com/mikomiel/privilege-broker/issues/397))

## Runtime Acceptance (Separate from Source & Cutover)

- [ ] R.1 Verify `/ready` reports `certificate_authority: "not_required"` in `pull` mode with zero CA key present and zero inbound ports on node executor. ([Issue #393](https://github.com/mikomiel/privilege-broker/issues/393))
- [ ] R.2 Execute one approved synthetic/canary operation end to end, confirming durable UPID, single-pass read-back, `verified: true` executor result, audit events, and Prometheus metric increments with bounded labels. ([Issue #393](https://github.com/mikomiel/privilege-broker/issues/393))
- [ ] R.3 Verify refusal paths live: requester refused on `/v1/pve/*`, SSH cert route returns `409 execution_mode_mismatch` for pull requests, `denied_targets` refused, and Read MCP refuses mutation config. ([Issue #393](https://github.com/mikomiel/privilege-broker/issues/393))
- [ ] R.4 Rehearse one simulated lost-result / crash recovery (verifying no double execution and no second grant) and verify rollback checklist stays current before retiring legacy SSH forced-command assets. ([Issue #393](https://github.com/mikomiel/privilege-broker/issues/393))
- [ ] R.5 Record exact deployed commit/tag, schema version, and check results; retire SSH CA keys, wrappers, and `sudoers` only after explicit operator sign-off. ([Issue #393](https://github.com/mikomiel/privilege-broker/issues/393))
