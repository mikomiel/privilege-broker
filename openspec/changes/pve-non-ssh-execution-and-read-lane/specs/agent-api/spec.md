## ADDED Requirements

### Requirement: Keyless request creation and explicit mode mismatch refusal in pull mode
When the broker runs with `PVE_BROKER_EXECUTION_MODE=pull`, `POST /v1/broker/requests` MUST NOT require `ssh_public_key` and MUST persist `execution_mode = 'pull'`, storing empty `ssh_public_key` and `ssh_fingerprint` values. Supplying `ssh_public_key` in `pull` mode MUST be refused with HTTP 422 (`invalid_request`). Calling `POST /v1/broker/requests/{request_id}/certificate` or `GET /v1/broker/requests/{request_id}/lease` on a `pull` request, or calling legacy requester `POST /v1/broker/requests/{request_id}/result` on a `pull` request, MUST fail deterministically with HTTP 409 and code `execution_mode_mismatch`.

#### Scenario: Agent creates a pull request without an SSH key
- **WHEN** an authenticated agent calls `POST /v1/broker/requests` in `pull` mode without `ssh_public_key`
- **THEN** the broker returns HTTP 201 with `request_id`, `status: "pending"`, `expires_at`, `digest`, `approval_url`, `poll_after_seconds`, and `execution_mode: "pull"`

#### Scenario: Caller requests an SSH certificate for a pull request
- **WHEN** a caller calls `POST /v1/broker/requests/{request_id}/certificate` on a row with `execution_mode = 'pull'`
- **THEN** the broker refuses with HTTP 409 (`execution_mode_mismatch`) and issues no certificate

### Requirement: Requesters can list their own PVE requests with non-secret summaries
`GET /v1/broker/requests` MUST return only requests belonging to the caller's verified `(mtls_identity, observed_source_ip)`, ordered newest-first with a bounded `limit` (default 20, max 100), a `cursor` for the next page and optional effective-status filter. Each entry MUST include only non-secret summary fields (`request_id`, `action`, `target_kind`, `target_id`, `execution_mode`, `status`, `execution_state`, `pickup_state`, `created_at`, `expires_at`, `pickup_deadline`, `has_result`) and MUST omit SSH keys, reasons from other callers, and lease/grant payloads.

#### Scenario: Requester lists requests with another identity present
- **WHEN** requester A calls `GET /v1/broker/requests` while requester B has requests in the same database
- **THEN** requester A receives only requester A's summary entries

#### Scenario: Caller supplies an excessive limit
- **WHEN** a caller passes `limit` greater than 100 or less than 1
- **THEN** the broker refuses with HTTP 422 (`invalid_request`)

### Requirement: Status replies distinguish verified executor results and claim-only pull state
For `execution_mode = 'pull'`, `GET /v1/broker/requests/{request_id}` MUST expose `execution_mode: "pull"`, report `execution_state: "claimed"` (indicating a recorded broker claim, **not** confirmed dispatch start; PVE does not emit `"executing"` per `privilege_broker/pve/service.py:221-222`) with `poll_after_seconds: 15` while `claimed_at IS NOT NULL`, `now < grant_expires_at`, and no result exists, and report `execution_report.verified: true` with `execution_source: "executor"` when `claimed_by` has submitted a result. `digest` MUST continue to carry the canonical request/approval display digest (`broker_requests.digest`), distinct from `arguments_digest`. Legacy `execution_mode = 'ssh'` rows MUST keep `execution_mode: "ssh"` (even if stored as `NULL` prior to schema step 16) and `execution_report.verified: false`.

#### Scenario: Pull request is claimed with no result yet
- **WHEN** the requester polls status while the grant is live and no result has arrived (including when the claim response was lost)
- **THEN** the reply reports `execution_state: "claimed"`, `pickup_state: "picked_up"`, and `poll_after_seconds: 15` without claiming dispatch started

#### Scenario: Legacy SSH row is read after schema step 16 upgrade
- **WHEN** a requester reads a row written before step 16 where `execution_mode` is `NULL`
- **THEN** the broker treats it as `ssh` and keeps `execution_report.verified: false`

### Requirement: Go MCP surfaces closed machine-readable failure outcomes
The Go MCP mutation server MUST classify every failure into a closed machine-readable outcome (`refused`, `not_sent`, or `uncertain`) matching `#102` and carry explicit MCP `ToolAnnotations` on every tool. A `refused` or `not_sent` outcome MUST be emitted only when the server knows no request was created; every ambiguous failure after transmission started MUST return `uncertain` and instruct the caller not to retry blindly.

#### Scenario: Direct mTLS create call times out after write
- **WHEN** the broker connection times out after sending `POST /v1/broker/requests`
- **THEN** the MCP tool returns outcome `uncertain` without retrying the create request

#### Scenario: Policy refuses the target before creating a row
- **WHEN** the broker returns HTTP 403/409/422 with `code: "policy_refused"`
- **THEN** the MCP tool returns outcome `refused` with the sanitized broker refusal reason

## MODIFIED Requirements

### Requirement: Each refusal has a stable code
Each JSON refusal that the application makes MUST contain a text in `detail` and a `code` from one documented list, adding `execution_mode_mismatch` for calls incompatible with a request's persisted `execution_mode`. The code of a reason MUST NOT change, and one reason MUST have the same code on every route. The HTTP status of a present refusal MUST NOT change. A code MUST NOT show more than the status and text show.

#### Scenario: Unknown new code received by an older client
- **WHEN** an older client receives `execution_mode_mismatch` with HTTP 409
- **THEN** it classifies the refusal from HTTP 409 without failing to parse the response
