## Purpose

Provide a standalone, structurally non-mutating, non-SSH lane for typed Proxmox VE metadata reads and bounded node diagnostics, isolated from approval signing, mutation execution, and the mutation audit journal.

## ADDED Requirements

### Requirement: Read lane is structurally isolated from mutation authority
The read lane MUST run as a separate process (`privilege-broker-pve-read`) on a separate listener and prefix (`/v1/pve/reads`), authenticate solely with read-only PVE credentials (`PVEAuditor` or narrower audit-only permissions in a `0600` regular file), and write payload-free audit records to a separate read audit sink (never `broker_audit_events`). A static import-boundary test MUST prove that read-lane modules import zero signing keys (`core.signing`), WebAuthn ceremonies (`core.ceremony`, `webauthn`), leases, SSH certificate signers, mutation service/dispatcher code, `ClaimStore`, or `execution_state`.

#### Scenario: Read-lane module imports a signing or mutation module
- **WHEN** a code change introduces an import of `core.signing`, `core.ceremony`, `pve.service`, `pve.dispatcher`, or `execution_state` inside `privilege_broker/pve/read_*.py`
- **THEN** the CI static import-boundary test fails

#### Scenario: Read call completes
- **WHEN** an authorized `R0` or `R1` read completes
- **THEN** the read audit sink records timestamp, verified identity, action, target, tier, outcome, truncation counts, and duration without payload text and without writing to `broker_audit_events`

### Requirement: Four-tier risk model and Policy v3 grants govern every read
Every read operation MUST belong to one of four closed tiers: `R0` (allowlisted structural metadata, dropping `description`, `hookscript`, cloud-init secrets, and notes), `R1` (explicit Policy v3 `reads` per-target grants or `host_units` allowlist: `ct.logs`, `ct.docker_logs`, `ct.service_status` fixed non-environment properties only, `host.logs`, `backup.verify` `zstd -t` verdict only, `backup.app_status` `<= 1 KiB`), `R2` (reserved and unimplemented; always refused), and `R3` (permanently hard-excluded: `ct.exec`, arbitrary file/archive reads, `systemctl show -p Environment`/`EnvironmentFiles`, raw host auth/sshd/audit logs, admin-key SSH probes, guest secret/config blobs). Typed classification and Policy v3 `denied_targets`/grants MUST be the primary secret control, never regex redaction.

#### Scenario: Unlisted target or denied target requests an R1 read
- **WHEN** a requester calls `ct.logs` for a container absent from `reads.ct["ct.logs"]` or present in `denied_targets.ct`
- **THEN** the read lane refuses with `PVE_READ_REFUSED` without invoking the collector

#### Scenario: Caller requests an R3 read or environment property
- **WHEN** a request attempts `ct.exec`, arbitrary file reading, raw auth/sshd logs, or `Environment` properties in `ct.service_status`
- **THEN** the read lane refuses unconditionally regardless of policy file contents

#### Scenario: Host log request names an unlisted unit
- **WHEN** `host.logs` specifies a systemd unit not listed in Policy v3 `reads.host_units` (or an excluded auth/sshd unit)
- **THEN** the read lane refuses with `PVE_READ_REFUSED`

### Requirement: Read responses use the capped, sanitized `pve-read.v1` envelope
Every successful read response MUST conform to `pve-read.v1` containing `schema`, `action`, `target_kind`, `target_id`, `node`, `observed_at`, `risk_tier` (`R0` or `R1`), `truncated`, `omitted_bytes`, `omitted_lines`, `untrusted_output: true`, and `data`. Hard caps MUST be enforced before JSON serialization: at most 500 lines, 2000 characters per line, 64 KiB for `R1` diagnostics, 256 KiB for `R0` inventory, 1 KiB for `backup.app_status`, 30 seconds diagnostic timeout, and 240 seconds `backup.verify` timeout. Control, zero-width, blank, marker-bracket, and bidi characters MUST be rendered as `⟦U+XXXX⟧` via `privilege_broker/core/text.py` (preserving only `\n` and `\t` in multiline log payloads).

#### Scenario: Diagnostic output contains bidi overrides and exceeds 500 lines
- **WHEN** `ct.logs` collects 750 lines including a bidi override character and an ANSI escape sequence
- **THEN** the collector caps output pre-serialization to 500 lines, replaces the bidi/escape characters with `⟦U+XXXX⟧`, sets `truncated: true`, `omitted_lines: 250`, non-zero `omitted_bytes`, and `untrusted_output: true`

#### Scenario: Collector exceeds its timeout
- **WHEN** `backup.verify` exceeds 240 seconds or another diagnostic exceeds 30 seconds
- **THEN** the collector terminates the child process and returns `PVE_READ_UNAVAILABLE`

### Requirement: Secondary credential-envelope tripwire fails closed
Before returning any `pve-read.v1` response, the read lane MUST run a secondary credential-envelope tripwire checking for PEM private-key blocks, bearer/JWT structures, known token prefixes, and credential header/env assignments. On any match, the read lane MUST discard the entire payload, emit a payload-free `sensitive_blocked` audit event, and return `PVE_READ_SENSITIVE_BLOCKED`. This tripwire is defense in depth and MUST NOT replace typed classification or Policy v3 allowlists.

#### Scenario: Log stream accidentally includes a private key block
- **WHEN** an allowed `R1` log output contains a PEM private-key header
- **THEN** no log text is returned, the audit sink records `sensitive_blocked` without payload, and the caller receives `PVE_READ_SENSITIVE_BLOCKED`

### Requirement: Go Read MCP is mode-separated and exposes zero mutation tools
The Go Read MCP server (`#399`) MUST expose only typed `R0`/`R1` read tools, declare explicit `ToolAnnotations` (`ReadOnlyHint: true`, `DestructiveHint: false`, `IdempotentHint: true`, `OpenWorldHint: false`), include instructions stating all returned content is untrusted data, and map failures strictly to the closed error codes `PVE_READ_REFUSED`, `PVE_READ_UNAVAILABLE`, `PVE_READ_TRUNCATED`, and `PVE_READ_SENSITIVE_BLOCKED`. Startup MUST fail closed if any mutation configuration is supplied.

#### Scenario: Read MCP receives mutation configuration at startup
- **WHEN** mutation broker endpoints, mutation certificates, bridge commands, or mutation flags/env vars are supplied to the Read MCP server
- **THEN** startup exits non-zero without registering tools or opening stdio/network handlers

#### Scenario: Structured inventory exceeds cap without safe partial serialization
- **WHEN** an `R0` inventory response cannot fit inside 256 KiB cleanly (or a caller disallows truncation)
- **THEN** the Read MCP returns `PVE_READ_TRUNCATED` rather than corrupt JSON
