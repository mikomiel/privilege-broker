# PVE configuration

This page describes the settings and the behaviour of these parts: the approval
service, the UniFi provider, the bridge, the worker, the read lane, the target
dispatcher, the pull executor and notifications. A generic execution-outcome API
is not included yet. Deployment, credentials and TLS remain decisions of the
operator. No example grants access to a real target.

New here? Start with [first installation](first-installation.md). The
[updater](updater.md) has its own page.

| You want to | Read |
| --- | --- |
| Say what an agent can request | [Target policy](#target-policy) |
| Set up the approval service and its proxy | [Approval service](#approval-service), [frontend trust boundary](#frontend-trust-boundary) |
| Enroll and manage passkeys and admins | [Enrollment and approval](#enrollment-and-approval), [Security page](#security-page-security) |
| Stop a wrong approval before it is used | [Hold](#hold-after-an-approval), [withdraw an approval](#withdraw-an-approval), [closed state](#closed-state) |
| Monitor the service | [Readiness](#readiness), [metrics](#metrics), [alerts](#alerts) |
| Handle an operation with an unknown outcome | [Unknown outcomes](#unknown-outcomes) |
| Keep the database small or export the audit log | [Retention](#retention-of-pve-requests), [audit retention](#audit-retention), [audit export](#audit-export) |
| Understand a refused call | [Refusal codes](#refusal-codes), [request limits](#request-limits) |
| Connect an agent | [Bridge command](#bridge-command), [MCP server](#mcp-server) |
| Run approved operations | [Worker command](#worker-command), [target dispatcher](#target-dispatcher) |
| Run approved operations without SSH | [Pull executor command](#pull-executor-command) |
| Let an agent read PVE metadata | [Read lane](#read-lane) |
| Get told about new requests | [Operator notifications](#operator-notifications) |
| Use UniFi firewall approvals | [UniFi firewall approvals](#unifi-firewall-approvals) |

## Target policy

Load a deployer-owned JSON policy with `load_policy(Path(...))`. The canonical
loader accepts schema `version: 2` and `version: 3`, failing closed on
unreadable files, duplicate JSON keys, missing or unknown keys, boolean IDs,
excluded actions, or malformed values. An absent grant denies the operation.

- **Version 2** ([synthetic example](../examples/pve-policy.json)): requires
  exact keys `version`, `grants`, and `snapshot_retention_days`. It grants only
  per-container `ct.*` mutations (`ct.start`, `ct.stop`, `ct.reboot`,
  `ct.shutdown`, `ct.snapshot`, `ct.snapshot_prune`) and produces empty `vm`
  mutations, empty `denied_targets`, and zero implicit read grants.
- **Version 3** ([synthetic example](../examples/pve-policy-v3.json)): requires
  exact top-level keys `version`, `denied_targets`, `mutations`, `reads`, and
  `limits`:
  - `denied_targets` (`ct`, `vm`): lists of positive integer guest IDs that
    always win. Any overlap between `denied_targets` and a grant in `mutations`
    or `reads` in the matching guest namespace fails closed at load time.
  - `mutations` (`ct`, `vm`): per-namespace action-to-ID maps. `ct` accepts the
    six `ct.*` lifecycle/snapshot actions; `vm` accepts the matching six `vm.*`
    actions.
  - `reads` (`ct`, `vm`, `host_units`): R1 read grants only (`ct.logs`,
    `ct.docker_logs`, `ct.service_status`, `backup.verify`, `backup.app_status`
    under `ct`; `vm` is empty). `host_units` accepts strict systemd `.service`,
    `.timer`, or `.socket` names with no globs, path separators, or auth/audit
    units (such as `sshd.service`, `ssh.service`, `systemd-logind.service`, or
    `auditd.service`).
  - `limits`: requires `snapshot_retention_days` plus `max_read_lines` (`<= 500`),
    `max_read_line_chars` (`<= 2000`), `max_diagnostic_bytes` (`<= 65536`),
    `max_inventory_bytes` (`<= 262144`), `read_timeout_seconds` (`<= 30`), and
    `backup_verify_timeout_seconds` (`<= 240`). Deployers may tighten limits
    downward, never above the hard ceilings.

`EXCLUDED_ACTIONS` (canonical in `privilege_broker.pve.common`, re-exported by
`privilege_broker.pve.authorization`) permanently blocks `ct.exec`, `ct.enter`,
`ct.push`, `ct.pull`, `vm.guest_exec`, `ct.destroy`, `ct.purge`, `vm.destroy`,
`vm.purge`, `security.revoke`, `security.reconfigure`, `iam.create`,
`iam.update`, `iam.delete`, `acl.modify`, `token.create`, `token.revoke`, and
any action prefixed `iam.`, `acl.`, `token.`, or `access.`.

The loaded `Policy` exposes `policy_revision`, the SHA-256 digest of the
canonicalized policy structure, distinct from schema `version` (`2` or `3`).
The dispatcher enforces `snapshot_retention_days` against broker-owned
snapshots.

### Compare two policy files

`privilege-broker-pve-policy compare BROKER_POLICY DISPATCHER_POLICY` compares
the effective policy of the broker file with the one of a dispatcher file. It
needs only the base package. It reads both files with `load_policy`, makes no
network call and writes nothing. It compares files only. It does not prove what
a node has loaded.

The output names the two sides `broker` and `dispatcher`, not their paths. After
the first line, which states that limit, it has these lines:

| Line | When |
|---|---|
| `schema version: broker 2, dispatcher 3` | The versions differ |
| `mutation grants: same` or `different`, `read grants: same` or `different` | Always |
| `mutation grant only in broker: ct.start 7001, 7002`, also for `read grant` and `dispatcher` | One side has a grant that the other side does not have |
| `denied target only in broker: ct 7099`, also for `vm` and `dispatcher` | The denied targets differ |
| `host unit only in broker: pveproxy.service`, also for `dispatcher` | The host units differ |
| `limit max_read_lines: broker not set, dispatcher 500` | A limit differs. A version 2 file has only `snapshot_retention_days` |

The order of keys and repeated IDs or host units in a list do not matter.

| Status | Meaning |
|---|---|
| 0 | The same effect |
| 1 | A difference |
| 2 | A file cannot be read or is not valid, or wrong use. The message names the side |

A different schema version is a difference: the status is 1, also when all
grants are the same. The `policy_revision` of the two files is then not the
same. To check a change from version 2 to version 3, do not use the status
alone. Make sure that the output has the line `mutation grants: same`. Then
examine each other line. A version 3 file has limits that a version 2 file does
not have, and they show as `not set`.

## Approval service

The service needs the `server` extra. The base package does not include FastAPI,
WebAuthn or `uvicorn`, because the worker, the bridge and the dispatcher do not
use them. The container image includes the extra. Without the image, install the
wheel file with the extra:

```sh
uv build --wheel
pip install "$(echo dist/*.whl)[server]"
```

The project does not publish to a package index. Always give pip the wheel file,
not only the package name.

If the `uvicorn` command is missing, the installation does not have the `server`
extra.

From a clone of this repository, with Python 3.11+ and uv, the factory entrypoint
is the following. Provide the explicit configuration below first.

```sh
uv sync --frozen --extra server
uv run uvicorn privilege_broker.pve.service:create_broker_app_from_env \
  --factory --host 127.0.0.1 --port 8000 --http h11 --no-proxy-headers
```

This command is a deployment reference, not authorization to start a service.
`--http h11` selects the tested HTTP parser; without it, uvicorn uses another
parser when one is installed.
Use one worker and one store per process. Importing the module does not start
an app, open a database or load private keys. The legacy autostart environment
flag is not an entrypoint. The ASGI lifespan runs the
[maintenance task](#maintenance) and closes the factory-owned SQLite connection
at shutdown. Do not turn it off, for example with `--lifespan off`. An application
that mounts the broker application must run the lifespan of the broker
application, because a mount does not do this.

The factory writes the log lines of the service to standard error, from level
`INFO`, with time, level and logger name. To use your own format, give uvicorn a
`--log-config` file with a handler for the `privilege_broker` logger or for the
root logger. The factory then changes nothing. Set the level of that logger to
`INFO`: the root logger starts with `WARNING`, which hides the `INFO` lines. Do
not put the handler on a logger below `privilege_broker`. The factory does not
find it there, and the lines of that logger appear twice.

| Environment variable | Requirement |
| --- | --- |
| `PVE_BROKER_DATABASE` | Required private SQLite state path; protect the database, WAL and shared-memory files together. Before an upgrade, make a [backup](database.md#upgrade) |
| `PVE_BROKER_LEASE_KEY_PATH` | Required persistent Ed25519 PKCS#8 PEM private-key file, readable only by its owner |
| `PVE_BROKER_POLICY_FILE` | Required path of the JSON [target policy](#target-policy), version 2 or 3 |
| `PVE_BROKER_RP_ID` | Required WebAuthn relying-party hostname: the host of the origin or a parent domain of it, without a scheme, port or path |
| `PVE_BROKER_ORIGIN` | Required browser origin, exactly as a browser sends it: `https://`, a lower-case host name (not an IP address) and a port only if it is not the default. No path, slash at the end or space. `http://` is permitted only for `localhost` and `*.localhost` |
| `PVE_BROKER_ENROLLMENT_KEY` | Bootstrap secret, required only while enrollment is enabled (then not empty and not only spaces), supplied by the deployment's credential mechanism; never print it or put it in command arguments |
| `PVE_BROKER_ENROLLMENT_KEY_FILE` | Optional path of a [private file](#private-secret-files) with the key. Use it or `PVE_BROKER_ENROLLMENT_KEY`, not both |
| `PVE_BROKER_ENROLLMENT_ENABLED` | On or off (see below), default off. On enables initial bootstrap enrollment |
| `PVE_BROKER_MTLS_CLIENTS_JSON` | Explicit identity-to-observed-IP map; unset rejects all agent calls. A value may be one address or a non-empty list, for example `{"agent-demo":"192.0.2.10"}`. An identity must not be empty or appear twice |
| `PVE_BROKER_EXECUTORS_JSON` | Optional map of the [PVE executors](#pve-executor-routes) to their addresses, in the same form, for example `{"pve-node-a.example.test":"192.0.2.20"}`. An executor must not be a PVE requester or a UniFi identity. Without it, the executor routes do not exist |
| `PVE_BROKER_EXECUTION_MODE` | Optional: `ssh` (default, also when empty) or `pull`. Any other value stops the start without echoing it. In `pull` mode, create calls omit `ssh_public_key` and do not require `PVE_BROKER_CA_KEY_PATH` or `PVE_BROKER_CERT_SOURCE` |
| `PVE_BROKER_CA_KEY_PATH` | Optional private, unencrypted OpenSSH CA key for local `ssh-keygen`; absent returns `not_ready` for certificate fetch |
| `PVE_BROKER_CERT_SOURCE` | Required when CA signing is configured: one explicit restricted address or CIDR with a prefix length (lists, netmasks and IPv6 zones are not supported) |
| `PVE_BROKER_NOTIFY_BACKEND` | `discord` (default, also when empty), `ntfy` or `apprise`. Any other value stops the start |
| `PVE_BROKER_NOTIFY_WEBHOOK_FILE` | Optional private file containing the server-owned Discord webhook URL, ntfy topic URL or [Apprise API](#apprise) notification URL. The service does not start when it cannot use the file (see [operator notifications](#operator-notifications)) |
| `PVE_BROKER_NOTIFY_TOKEN_FILE` | Optional private file containing an [ntfy](#ntfy) access token, or the `user:password` login of an [Apprise API](#apprise) configuration. Not with the `discord` backend |
| `PVE_BROKER_LABELS_FILE` | Optional version-1 JSON file mapping positive container ID strings to deployer-owned display labels (never grants authority; PVE `policy.json` remains unchanged) |
| `PVE_BROKER_OPERATOR_SESSION_TTL_SECONDS` | Optional integer lifetime for operator console sessions on `/` (default `28800` / 8 hours, bounds `300` to `86400`) |
| `PVE_BROKER_APPROVAL_HOLD_SECONDS` | Optional integer from `0` to `30`, default `15`: the [hold](#hold-after-an-approval) after the approval of a sensitive operation, for PVE and UniFi. `0` turns it off |
| `PVE_BROKER_REQUEST_RETENTION_SECONDS` | Optional time in seconds, at least `172800` (2 days), after which the service deletes [old PVE requests](#retention-of-pve-requests). Without it, no PVE request is deleted |
| `PVE_BROKER_AUDIT_RETENTION_SECONDS` | Optional age in seconds, at least `7776000` (90 days), after which the service deletes [audit rows](#audit-retention) that no request needs. Without it, no row is deleted |
| `PVE_BROKER_ADMIN_MANAGEMENT_ENABLED` | On or off (see below), default off. On enables the [Security page](#security-page-security). Read [before you enable it](#before-you-enable-it) |
| `PVE_BROKER_PASSKEY_LEGACY_ALGORITHMS` | On or off (see below), default off. On also offers ES256 and EdDSA for a passkey that an admin adds, or an invited person registers, with the [Security page](#add-replace-or-revoke-a-passkey) |
| `PVE_BROKER_TRUST_CLIENT_ADDRESS_HEADER` | On or off (see below), default off. On makes the broker read `X-Broker-Client-Address` (see [request limits](#request-limits)) |
| `PVE_BROKER_MONITORING_TOKEN_FILE` | Optional private file with the bearer token for [`GET /ready`](#readiness) and [`GET /metrics`](#metrics): at least 32 printable ASCII characters without spaces. The service does not start when it cannot use the file |

The factory checks these values before it creates the database. A refused start
names the variable and does not repeat its value.

For an "on or off" setting, the value `true` turns it on. `false`, `0`, `no`, `off` and an empty
value turn it off, and so does a setting that is not set. Capital letters and spaces
at the start or end do not count. Each other value, also `1`, `yes` or `on`, stops
the start.

The factory does not create keys, install a TLS frontend, populate a target
policy or provision credentials. Protect secret files and process access with
the deployment's service identity. Do not store secrets in source or an
unprotected environment file.

### Private secret files

`PVE_BROKER_ENROLLMENT_KEY_FILE`, `UNIFI_BROKER_OPERATOR_PROXY_TOKEN_FILE` and
`PVE_READ_PVE_TOKEN_FILE` name a file with these rules:

- It is a regular file of at most 4096 bytes. A symbolic link to such a file is
  permitted. A FIFO, a device or a directory is not.
- Group and others have no access: use the mode `0400` or `0600`. The only permitted ACL is
  the one of systemd `LoadCredential` for a service with `User=`: root has the file, and
  only the account of the process can also read it. Its mode shows as `0440`.
- It belongs to the account of the process, or to root with exactly the mode `0400`.
  The process must be able to read it.
- It has one line of ASCII text. One line end, LF or CRLF, at the end is not a part of
  the secret.

For the first two settings, the variable without `_FILE` and the one with it exclude each
other: with both, the service does not start. An empty variable counts as not set. An
error names the variable, never the value or the path. The service reads the file also
when it does not need the secret, so remove the setting together with the file.

### Rotation of secrets

| Secret | When it is read | After a change |
| --- | --- | --- |
| `PVE_BROKER_ENROLLMENT_KEY`, `UNIFI_BROKER_OPERATOR_PROXY_TOKEN`, also from `_FILE` | Start | Restart the service |
| Files of `PVE_BROKER_LEASE_KEY_PATH`, `PVE_BROKER_MONITORING_TOKEN_FILE`, `PVE_BROKER_NOTIFY_TOKEN_FILE`, `PVE_BROKER_NOTIFY_WEBHOOK_FILE` | Start | Restart the service |
| File of `PVE_BROKER_CA_KEY_PATH` | Each certificate and the readiness check; `ssh-keygen` reads it | No restart |
| File of `PVE_READ_PVE_TOKEN_FILE` | Start, and each call to the PVE API | No restart |
| File of `PVE_READ_MONITORING_TOKEN_FILE` | Start | Restart the read lane |
| File of `PVE_BROKER_MTLS_KEY_PATH` | Start of the worker; each run of the bridge command | Restart the worker |

The table shows only when this product reads a secret. The other side, for example the
frontend, a dispatcher or PVE, must also get the new one.

### Frontend trust boundary

The service does not terminate agent mTLS. A separately configured local TLS
proxy must verify client certificates, strip caller-supplied metadata and set
`X-Pve-Broker-Mtls-Identity` and `X-Pve-Broker-Mtls-Source-Ip` from verified
transport facts. The extractor accepts these headers only from a loopback
peer and only when identity and observed address match the configured map.
The frontend sets the two mTLS headers and `X-Unifi-Broker-Operator` itself,
replacing the value of the caller. It passes the `Origin` of the browser once and
without a change; never set `Origin` to a fixed value.

The [nginx example](../examples/frontend/nginx.conf) and the
[Caddy example](../examples/frontend/Caddyfile) do this.
[First installation](first-installation.md) uses nginx and says how to
[use Caddy](first-installation.md#use-caddy-in-place-of-nginx).

Both examples remove each header that they do not name. On the agent port they pass the
optional [versions of the components](#versions-of-the-components).

Keep the backend inaccessible to agents and untrusted local processes. Loopback
alone does not authenticate a local caller. Disable Uvicorn proxy-header
rewriting as shown above so the peer remains the actual local frontend, not an
address from `X-Forwarded-For`. Deployers also own TLS, browser origin, request
size limits and isolation. The Python app cannot establish these host facts.

### Readiness

`GET /health` only shows that the process replies. `GET /ready` shows if the
broker can store a decision and issue a certificate. It needs the token from
`PVE_BROKER_MONITORING_TOKEN_FILE` as `Authorization: Bearer TOKEN`. Without
the setting, or with a wrong token, the reply is the same as for a path that
does not exist. The service reads the file only at start, so a new token needs a
restart. An empty setting counts as no setting.
In the container of the service,
[`privilege-broker-state ready`](database.md#check-that-the-service-is-ready)
reads the same file and calls `/ready`. Releases 0.9.0 and earlier do not have
this command.

The reply has status 200, or 503 when a check fails, with one code for each
check:

| Check | Passes when | Codes of a failure |
| --- | --- | --- |
| `database` | A small write commits in the broker database | `busy`, `read_only`, `full`, `error` |
| `storage` | The file system of the database has at least 16 MiB free | `low`, `error` |
| `certificate_authority` | `ssh-keygen` can load the key in `PVE_BROKER_CA_KEY_PATH` | `missing`, `unusable` |
| `temporary_directory` | A file can be written in the temporary directory | `unusable` |

The last two checks have the code `not_required` when the policy grants no PVE
operation. In `pull` mode they also return `not_required` when no active
pending or unpicked SSH rows remain; if active SSH rows remain without a CA they
return `missing`, and lock contention or database errors return `busy` or `error`.
The check signs nothing, issues no certificate and sends no
notification. It ends in less than 10 seconds, and a result stays valid for 5
seconds.

Do not use `/ready` as a restart signal. A restart does not repair a full disk
or a missing key. Use a reply of 503 for several minutes as an alert, because
another process or a certificate that is being signed can hold the database for a
short time. The check does not show that a notification or an executor works.

Refuse `/ready` and `/metrics` in the TLS frontend, on the listeners for
browsers and for agents. The monitoring system must reach the loopback port on
the broker host, or a separate listener that you protect.

### Closed state

While a file with the name `closed` is in the directory of the database, the
service refuses each call with HTTP 503 and the code `service_closed`. Only
`/ready` and `/metrics`, with their token, answer as usual. The state stays after
a restart.

Run the commands where `PVE_BROKER_DATABASE` has the same value and the same
directory as for the service, for example in its container. The account needs write
access to the directory. If the variable is not set, the commands stop with an
error and change nothing. To close the service:

```sh
directory=$(dirname "${PVE_BROKER_DATABASE:?}") && touch "$directory/closed"
```

Then confirm that `GET /health` replies with status 503 and the code
`service_closed`. With each other reply, do not assume that the service is closed.
To open it:

```sh
directory=$(dirname "${PVE_BROKER_DATABASE:?}") && rm "$directory/closed"
```

A call that already runs is completed. The [maintenance](#maintenance) also
continues. Close the service for example before you examine a problem. An approval
that nobody picked up before the closing can expire in this time.

The file `closed-by-updater` has the same effect. It is for the update program.
Do not create it, and remove it only in the
[manual recovery](updater.md#manual-recovery).

`/health` also gets 503 while the service is closed. If something restarts the
service after a failed health check, a restart does not open it.

### Metrics

`GET /metrics` gives the state of the broker in the Prometheus text format. It
needs the same token as `/ready`, and hides itself in the same way.

| Metric | Type | Meaning |
| --- | --- | --- |
| `privilege_broker_build_info` | Gauge | Always 1. The label `version` gives the version of the installed package, or `unknown` |
| `privilege_broker_ready` | Gauge | 1 for each readiness `check` that passes or is not required, or 0 |
| `privilege_broker_database_free_bytes` | Gauge | Free bytes on the file system of the database |
| `privilege_broker_http_replies_total` | Counter | HTTP replies for each `route`, `method` and `status` |
| `privilege_broker_audit_events_total` | Counter | Audit events for each `event` name |
| `privilege_broker_pve_claims_total` | Counter | Claim calls of PVE executors since the start, for each `outcome`: `claimed`, `conflict`, `expired`, or `refused` for each other refusal. Only with `PVE_BROKER_EXECUTORS_JSON`. An internal error counts only as an HTTP reply with status 500 |
| `privilege_broker_pve_results_total` | Counter | Result calls of PVE executors since the start, for each `state`: `succeeded`, `failed`, `refused` or `uncertain` for an accepted call, or `conflict` for one that differs from an earlier result. The same result again also counts. Each other refusal counts only as an HTTP reply. Only with `PVE_BROKER_EXECUTORS_JSON` |
| `privilege_broker_maintenance_last_success_timestamp_seconds` | Gauge | Time of the last complete [maintenance](#maintenance) run, or 0 before the first one |
| `privilege_broker_maintenance_failures_total` | Counter | Failed maintenance runs |
| `privilege_broker_component_last_call_timestamp_seconds` | Gauge | Time of the last call of a verified identity that named this `component` (`worker`, `bridge` or `mcp_server`, and `pve-executor` with `PVE_BROKER_EXECUTORS_JSON`), or 0 before the first one since the start. The name is a [claim](#versions-of-the-components). The bridge, the MCP server and a worker of 0.14.0 or earlier make no call while idle, so an old time of one of them is not a failure. A running [worker command](#worker-command) of a later version calls about every 30 seconds |

A request for the metrics also runs the readiness check, so the monitoring
system does not need to call `/ready`. If the database does not answer, the
reply has no event totals, but it still shows the failed check.

The HTTP replies and the maintenance values start at zero with each start of the service. `route` is the
template of the route, such as `/v1/broker/requests/{request_id}`. All paths
that match no route count together as `unmatched`, which includes `/ready` and
`/metrics` without the correct token. A method that HTTP seldom uses counts as
`other`. The status 500 is always present for each route.

The event totals are in the database and stay after a restart. The
[audit retention](#audit-retention) does not lower them. Each name is
always present, also with the value 0. The name `other` counts events that this
release does not know. A restored backup also restores its earlier totals. No
label contains a request ID, reason, target, identity or address.

### Maintenance

The service does its regular work on the database at the start and then 60 seconds
after the end of each run. This is the
[stored expiry of requests](#stored-expiry), the
[unknown outcomes](#unknown-outcomes) of PVE and UniFi operations, the
[retention of PVE requests](#retention-of-pve-requests), the
[retention of UniFi requests](#unifi-firewall-approvals), the
[audit retention](#audit-retention), the deletion of expired passkey
registrations, of which only a few exist, and the
[notices of identity changes](#notices-of-identity-changes) that are not sent yet. The work runs in
transactions of at most 100 rows with a pause between them, so that a decision does
not wait for the whole run. At shutdown, the service completes the present
transaction or attempt to send a notice, and does the remaining work after the next start.

A failed run writes a warning with the class of the error to the log and does not stop
the service. The next run tries again. No decision depends on this work, because each
one checks its own deadline.

### Stored expiry

The [maintenance](#maintenance) stores the status `expired` for each PVE and
UniFi request whose deadline for the decision or for the pickup is over, also
when nobody reads the request. It writes one audit event for each request:

| Request | PVE event | UniFi event |
| --- | --- | --- |
| Nobody decided it | `request_expired` | `unifi_request_expired` |
| It was approved, and nobody picked it up | `approval_not_picked_up` | `unifi_approval_not_picked_up` |

A read of a PVE request that finds it expired stores the same, and only one of
the two writes the event. Each decision and each pickup still checks its own
deadline, so no approval lasts longer if this work does not run.

The first start with this function stores the expiry of the requests that ended
before it, and writes one `request_expired` event under `request-expiry` with
their numbers. So no alert fires for an old approval.

### Unknown outcomes

The outcome of an operation is unknown in these cases:

| Case | PVE | UniFi |
| --- | --- | --- |
| The result is `uncertain`. The case opens at once. | The worker or the executor reported it, or it sent two different reports | The executor reported it |
| There is no result. The [maintenance](#maintenance) finds this case. | The worker announced a report, and none arrived until 90000 seconds (25 hours) after the last deadline of the request, `expires_at`. Or an executor claimed the request, and its grant ended | The executor claimed the request, and its grant ended |

A PVE worker tries to send its report until 24 hours after the deadline. A worker that
does not announce a report, such as one of an early release, opens no case when it
sends none.

The broker then writes the audit event `pve_execution_uncertain` or
`unifi_execution_uncertain`, once for each request, and the
[console](#operator-history-console-) shows the case as open.

1. Check on the target whether the change was made. Do this before a new request.
2. Select **Mark as checked** in the console. This needs a signed-in session, but no
   passkey. The broker stores who did it and when, and writes the audit event
   `pve_outcome_checked` or `unifi_outcome_checked`. This cannot be undone.

To mark a case as checked gives no authority, starts nothing and does not change the
reported result. A result that arrives later is still stored, before and after this.
It does not close the case, and it does not open a checked case again.

The retention of requests never deletes an open case. It can delete a checked
case, also without a result. If the request is older than the limit, the next
maintenance run deletes it. The audit events stay. PVE requests have a retention
only [with its setting](#retention-of-pve-requests).

The first start with this function opens the cases that exist at that time. The console
shows them, but there is no event for them, so no alert fires. If you
[restore a backup](database.md#restore-a-backup), a case that was checked after the
backup is open again.

### Retention of PVE requests

Without `PVE_BROKER_REQUEST_RETENTION_SECONDS`, the service deletes no PVE request.
With it, the [maintenance](#maintenance) deletes a request when its last deadline,
`expires_at`, is at least this number of seconds ago and one of these is true:

- It was denied or cancelled, or it expired.
- The worker fetched its certificate, or an executor claimed it.

It never deletes these requests:

- A request with an open [unknown outcome](#unknown-outcomes). Mark the case as
  checked first.
- A request whose announced report did not arrive. The report can still arrive, or the
  request becomes an unknown outcome.
- A claimed request without a result, until its case is
  [checked](#unknown-outcomes).
- A request with a status that this release does not know.

The smallest value is `172800` (2 days). It is longer than the time in which a worker
sends its report and in which a client can repeat an `Idempotency-Key`. With a smaller
value, or with text that is not a number, the service does not start.

A deleted request is no longer in the console, and its approval page and its status no
longer exist. For the agent, the worker and the executor, the reply is `request_not_found`. The worker
does not try again and keeps its local result. A create call with the key of a deleted
request makes a new request, which needs its own approval.

Each transaction that deletes requests writes one `pve_requests_pruned` event under
`pve-retention`, with their number. The audit events of the requests stay until the
[audit retention](#audit-retention) deletes them. Deleted requests come back only from
a backup. If you restore one, the next maintenance run deletes its old requests again.

### Audit retention

Without `PVE_BROKER_AUDIT_RETENTION_SECONDS`, the service deletes no audit row.
With it, the [maintenance](#maintenance) deletes a row only when all of this is
true:

- The row is older than this number of seconds.
- No PVE request and no UniFi request has the ID of the row. Without the
  [retention of PVE requests](#retention-of-pve-requests), these requests stay, so
  their rows stay too. A row that belongs to no request, such as a refused
  sign-in, follows the same age limit.
- The event does not change who can approve: it is not `passkey_enrolled`,
  `passkey_added`, `passkey_adopted`, `passkey_revoked`, `admin_added`, `admin_removed`,
  `admin_recovered` or `enrollment_bootstrap_completed`.
- The next row of the log is also older than this number of seconds. So the
  newest row always stays.

The smallest value is `7776000` (90 days). With a smaller value, or with text
that is not a number, the service does not start.

Each transaction that deletes rows writes one `audit_rows_pruned` event under
`audit-retention`, with the number of rows and the first and last ID. Rows between
these two IDs can stay. This event belongs to no request, so a later run can
delete it after the same time.

A run reads 100 rows, and continues with the next 100 while it deletes rows. The
next run reads on from there, and after the newest row it starts again at the
first one. A row can thus stay longer than the limit: one pass over 100,000 rows
that all stay takes about 17 hours.

Deleted rows come back only from a backup or from the files of the
[audit export](#audit-export). The database file does not become smaller, but
SQLite uses the free space again.

If you use the audit export:

1. Before you set the limit, run `export` until it ends with status 0. The service
   starts to delete rows directly after its start.
2. Then run it more often than the limit, and correct a failed run before the limit
   is over.

Then each row is in a file before the service deletes it, `verify` reports nothing
for the rows that retention deleted, and `export` can continue, because the last
row of its newest file stays. Without these steps, `export` can stop with status 1,
because the rows of its newest file are not in the database. Then keep the
directory as evidence and start a new one.

### Alerts

The [sample rules](../examples/monitoring/alerts.yaml) are for Prometheus. They
expect a scrape job with this name on the broker host:

```yaml
scrape_configs:
  - job_name: privilege-broker
    scrape_interval: 1m
    authorization:
      credentials_file: /etc/prometheus/privilege-broker-token
    static_configs:
      - targets: ["127.0.0.1:8000"]
```

Use the port of your service. The file contains the token of
`PVE_BROKER_MONITORING_TOKEN_FILE`, and only the monitoring system needs to read
this copy.

| Alert | First response |
| --- | --- |
| `PrivilegeBrokerDoesNotAnswer` | Check the service and its log. A wrong token has the same effect, because the broker then replies 404. |
| `PrivilegeBrokerNotReady` | Call `/ready` and read the code of the failed check in [Readiness](#readiness). A restart does not repair a full disk or a missing key. |
| `PrivilegeBrokerNotificationFailed` | Open the operator console, because a request can wait there. Then check the webhook file and the egress of the service. |
| `PrivilegeBrokerServerErrors` | Read the service log at the time of the error. |
| `PrivilegeBrokerManyRefusedPasskeys` | Check the origin in the browser and the clock of the broker. If you find no cause, treat it as an attack and close the access to the frontend. |
| `PrivilegeBrokerApprovalNotPickedUp` | Check that the PVE worker or the UniFi executor runs and can reach the service. The approval has ended, so the requester must send a new request. |
| `PrivilegeBrokerUnknownOutcome` | Check the target before a new request, because the change was possibly made. Then [mark the case as checked](#unknown-outcomes) in the operator console. |
| `PrivilegeBrokerMaintenanceDoesNotRun` | Call `/ready`, and read the service log for `maintenance failed`. |

The rules have no severity and no receiver. Add the labels that your alert
manager uses, and send one test alert to a person before you depend on them.

After you restore a backup, the event totals are lower than before. Prometheus
reads this as a new start of the counter, so the four alerts for events can fire
once without a new event.

An alert never changes a request. It does not approve, deny or repeat one.

### Audit export

`privilege-broker-audit export` copies new audit rows to files. It only reads the
database, so the service can run at the same time. Run it regularly, for example
from a timer, as the account of the service. Create the directory once, as root,
and replace `SERVICE_ACCOUNT` with that account:

```sh
install -d -m 0700 -o SERVICE_ACCOUNT /var/lib/privilege-broker-audit
```

Then run this command as the account of the service:

```sh
privilege-broker-audit export --database "$PVE_BROKER_DATABASE" --directory /var/lib/privilege-broker-audit
```

The directory must exist, belong to the account that runs the command and have
mode `0700`. The command writes its files only there. In the container image, run it in the
container of the service and mount a writable directory for the files.

After a restore of the database, start a new directory, as the
[restore guide](database.md#restore-a-backup) shows.

**The files contain the reasons of requests, names of operators, identities of
agents, digests and key fingerprints. Protect them in the same way as the
database.** A person who can change the database and the files can change both.
Only a copy on a host that the broker host cannot change is evidence. Copy the
files there and do not move them: the next run needs the newest file in the
directory to continue. Use one directory for one database.

Each file has mode `0600` and at most 10,000 rows, so a large first run writes
more than one file. The name contains the first and the last row ID. The first
line has the format, the ID range and the IDs that are missing. The first run
starts at ID 1, so it also records the rows that were deleted before it. Then
there is one JSON line for each row, and a last line with the number of rows and a
SHA-256 of the lines before it. A run without new rows writes no file. `export.tmp` is an
incomplete file, which the next run removes.

| Status | Meaning | What to do |
| --- | --- | --- |
| 0 | All new rows are in the files | Nothing |
| 1 | The command could not do its work, and the reason is on stderr | Correct the cause and run it again. If the database has another history, for example after a restore, or no row of the last file, keep the directory as evidence and start a new one. If the last file is damaged, get it from your other copy |
| 2 | The arguments are wrong | Correct the command |
| 3 | The new rows are in the files, but other rows were deleted before this export | Find out who deleted them. The first line of the file contains their IDs, and the next run does not report them again. If the newest rows were deleted, their IDs are only on stderr, and each run returns 3 until a file with a newer row records them |

While the service is stopped, SQLite creates an empty `-wal` and a `-shm` file next
to the database, and the next start of the service uses them. The command
therefore needs write access to the directory of the database at that time, and
returns status 1 without it. This is also true for `verify`.

#### Compare the files with the database

`privilege-broker-audit verify` compares all files in a directory with the
database, or with a backup of it. It writes no file in the directory, so the
directory can be read-only and can belong to another account:

```sh
privilege-broker-audit verify --database "$PVE_BROKER_DATABASE" --directory /var/lib/privilege-broker-audit
```

For evidence, compare the copy from the other host and not the directory on the
broker host.

Each line that starts with `FOUND` gives the IDs or the file of one finding:

- A row in the database is different.
- An event that changes who can approve (`passkey_enrolled`, `passkey_added`,
  `passkey_adopted`, `passkey_revoked`, `admin_added`, `admin_removed`, `admin_recovered`
  or `enrollment_bootstrap_completed`) is missing in the database.
- Another row that is less than 90 days old is missing in the database. An older
  row can be missing, and the command does not report it.
- The newest rows are missing in the database.
- The database has rows with an ID below 1. The service never writes such rows, and
  `export` does not copy them.
- No row of the files is in the database, so its history cannot be compared.
- A file is damaged or missing, or two files have the same IDs. The first file
  starts at ID 1.
- The database ends before the files. It is probably an older backup.

When the database has no row of the last file, `export` stops with status 1,
because it must not add rows to files that can have another history. `verify` adds
nothing, so it still checks all files.

The command also prints the IDs that were deleted before an export. This is not a
finding, because `export` reports it with status 3, unless that run stops early.
The last line gives the number of the compared rows and the ID range of the files.
Check that the range reaches the last export: the command cannot know that the
newest file is missing.

| Status | Meaning | What to do |
| --- | --- | --- |
| 0 | No finding | Check the range in the last line |
| 1 | The command could not do its work, for example because the directory has no files, and the reason is on stderr | Correct the cause and run it again |
| 2 | The arguments are wrong | Correct the command |
| 3 | There is at least one finding | Keep the database and the files, and find the cause. If a file is damaged or missing, get it from your other copy and run the command again |

### Request bodies

The service refuses a request body above 256 KiB (262,144 bytes) with HTTP 413,
on every route of the broker and before it reads a passkey, a session or the
database. The refusal counts against the request limit of the route. The schema
route `GET /openapi.json` does not read a body, so it has no such limit.

A UniFi proposal has a smaller limit of 32 KiB, measured in its canonical JSON
form. Set the limit of the frontend to 256 KiB or more; a smaller one can refuse
a valid proposal.

A request that is not valid gets HTTP 422. This refusal also counts against the
request limit of the route. The reply never repeats the input:

```json
{"detail": "the request is not valid", "code": "invalid_request", "fields": [{"location": ["body", "ct_id"], "type": "int_type"}]}
```

`detail` is text. `fields` has at most 20 entries. An entry also has a `message`
when the service has its own fixed text for the reason, for example `reorder
must change the current ordering`. When a request has a field that the service
does not know, `location` names the object that contains it. Some refusals that
need the stored request have no `fields`. `NaN`, infinite numbers, numbers with
thousands of digits, very deep nesting, and text with a lone surrogate or invalid
UTF-8 are not valid in any JSON body. For these, `location` is `["body", 0]` and
does not name the field.

### Refusal codes

Each JSON refusal has a text for a person in `detail` and a `code` for a program:

| Code | Status | Reason |
| --- | --- | --- |
| `access_denied` | 403, 409 | The identity, its source, its role or the origin is not accepted |
| `authentication_required` | 401 | The enrollment key is missing or wrong, or the operator is not signed in |
| `body_too_large` | 413 | The request body or the proposal is above the size limit |
| `capability_missing` | 409 | The executor does not report the capability for this operation |
| `certificate_already_fetched` | 409 | The one certificate of this request is already issued |
| `connection_closed` | 400 | The client closed the connection before the end of the body |
| `digest_mismatch` | 409 | The stored proposal does not match its digest or its request, or JSON cannot carry one of its values |
| `execution_mode_mismatch` | 409 | The request is for an executor and this route is only for execution through SSH, or the reverse |
| `idempotency_conflict` | 409 | The `Idempotency-Key` belongs to a request with different input |
| `internal_error` | 409 | An error in the broker. The operator of the broker must check it, not the agent. Only the log of the broker has the reason |
| `invalid_request` | 400, 409, 422 | A value is not valid; `fields` names it, if present |
| `key_mismatch` | 409 | The SSH key is not the key of this request |
| `method_not_allowed` | 405 | The path does not accept this method |
| `no_passkey` | 409 | No passkey is registered |
| `passkey_refused` | 409 | The passkey check failed; the code does not say why |
| `pending_limit_reached` | 429 | The identity has too many pending requests |
| `policy_refused` | 403, 409 | The policy does not permit this action or target |
| `rate_limited` | 429 | The request limit of the route is reached |
| `request_expired` | 409 | The time of this request or its lease is over |
| `request_not_found` | 404, 409 | No request has this ID |
| `request_state_conflict` | 409 | The state of the request or enrollment does not permit this call |
| `result_conflict` | 409 | The caller has no claim for this result, or another result is stored |
| `route_not_found` | 404 | The path does not exist or is not available |
| `service_closed` | 503 | The service is [closed](#closed-state) for an update or by a person. The same call can succeed later |

A code never gets another meaning, but a text can change. A client must decide
from the HTTP status when `code` is missing or unknown. A `rate_limited` reply
also has the text in `error`, as in earlier releases. An unhandled error (HTTP
500) and a refusal by the TLS frontend do not use this format.

The Python client `BrokerClient` gives the code in the `code` attribute of
`BrokerHTTPError` and `BrokerUnavailable`. The attribute is `None` when the reply
has no usable code, and it can have a code that the installed release does not
know. The class of the error depends only on the HTTP status.

### Request limits

Agent routes check the caller's mTLS role first and then count the call against
its verified identity. One identity can have 10 pending requests per provider;
the next one gets HTTP 429 until a decision or expiry releases a place.

Each identity has one count per agent route, for all request IDs together. The
limits per minute leave room for 10 pending requests and the packaged PVE
worker, which asks for the status of each request every 5 seconds:

| Route | PVE | UniFi |
| --- | --- | --- |
| Create a request | 10 | 60 |
| List requests | 60 | 60 |
| Read the status of a request | 300 | 300 |
| Lease | 120 | - |
| Certificate, cancel and lease public key, each | 60 | - |
| Result | 120 | 120 |
| Work and claim, each | 120 | 120 |
| Recovery | 120 | 120 |

The status limit is enough for 10 active requests of one identity, if the client
waits for `poll_after_seconds` between two status calls of a request. A PVE
worker with the same identity is included. An active request waits for a decision,
for the end of a [hold](#hold-after-an-approval) or for its pickup. The limit of 10 pending requests does not count an approved
one, so an identity can have more active requests. A client then needs a longer
interval, or some calls can get 429.

The approval routes for a browser have the same limits per minute for both
providers. They count each address and each request ID on its own:

| Browser route | Limit |
| --- | --- |
| Approval page, its options and its status, each | 30 |
| Approval | 5 |
| Denial | 3 |

An open approval page asks for the status every 3 seconds until the pickup, so
it uses 20 of the 30 status calls. After the pickup, a PVE page asks every 15
seconds, and only while a report that the worker announced is missing. A route
without its own limit has the default limit: 60 per minute for each address and
URL path.

The page for the link of a [recovery](database.md#recover-an-admin) has the default
limit. Its options have a limit of 20 per minute and its completion one of 10 per minute.

The [Security page](#security-page-security) has these limits per minute for each
address and URL path: 60 for the page and 60 for its data, 20 for the proposal of a
change and 5 for its confirmation, 20 for the options of a new passkey and 10 for its
completion.

The PVE approval page, its options and status, the approval and the denial are
for the browser of an operator. The broker refuses a caller with a configured
mTLS identity, of either provider, on these five routes with HTTP 403. It does
this before it reads the request. An agent reads
`GET /v1/broker/requests/{request_id}` and withdraws its own pending request, also during a
[hold](#hold-after-an-approval), with `POST /v1/broker/requests/{request_id}/cancel`. The three routes of the recovery page
and the six routes of the Security page refuse such a caller in the same way. An
operator must thus not use a browser with a client certificate of an agent. This
rule separates roles; it is not a barrier. A caller without a certificate that can
reach these routes counts as a browser, and an approval always needs a passkey.

Calls that the broker refuses because of the role have their own count: 60 per
minute for each identity, or for each address without a configured identity, for
all these routes and the agent routes of both providers together. A call to a
UniFi browser route without the operator proxy authorization is in the same count.
Refused calls do not use the limits of valid calls. The next refused call gets
HTTP 429.

The service reads the body before it checks the role. An agent that sends a body
above the size limit to one of the five routes gets HTTP 413. A body that is not
valid JSON gets HTTP 422 on `POST /v1/broker/requests/{request_id}/approval`; the
other four routes do not parse a body. These calls count against the limit of the
route, but for the identity of the agent and not for the address of a browser.

The UniFi browser routes do not refuse a caller with an mTLS identity that also
has the operator proxy authorization, but they count its calls for that identity.
Enrollment and the operator console never count against an mTLS identity, also
when the frontend sends one. Routes with a request ID count each ID on its own,
because browsers can share one address: one caller must not stop the approval of
all requests.

By default browser routes count against the peer address. Behind a local
frontend that is one address, so all browsers share each limit. To give each
browser its own limit, the frontend must do all of these:

1. Set `X-Broker-Client-Address` on every request that it forwards to the broker,
   from the address of the connection that it accepted. Behind another proxy, see
   the next paragraph.
2. Overwrite a value that the caller sent. Do not append to it.
3. Send exactly one IPv4 or IPv6 address, without a port or a list.
4. Do this on every listener and in every location, also on the mTLS listener,
   because the approval pages can be reachable there too.

With two or more proxies, the connection comes from the proxy in front, so all
browsers still share each limit. The local frontend must then take the browser
address from that proxy, but only when the connection comes from the address of
that proxy. The proxy in front must overwrite its own address header. Example for
nginx with the [real IP module](https://nginx.org/en/docs/http/ngx_http_realip_module.html),
where `192.0.2.10` is the proxy in front:

```nginx
# In the server block that receives the browser connections.
set_real_ip_from 192.0.2.10;
real_ip_header X-Real-IP;

# In each location that forwards to the broker.
proxy_set_header X-Broker-Client-Address $remote_addr;
```

- nginx inherits `proxy_set_header` only into a block that has no
  `proxy_set_header` of its own. Repeat the line in each block that has one.
- `set_real_ip_from` changes `$remote_addr`. If `X-Pve-Broker-Mtls-Source-Ip`
  also uses `$remote_addr`, do not set `set_real_ip_from` on the mTLS listener.

Then set `PVE_BROKER_TRUST_CLIENT_ADDRESS_HEADER=true`. Do not set it before the
frontend meets these conditions, because a caller could then choose its own
limit. The broker reads the header only from a loopback peer. A missing,
repeated or invalid value counts against the peer address. IPv6 addresses count
per `/64` network. The header affects only request limits, never authorization.

### Enrollment and approval

[First installation](first-installation.md#6-enroll-your-passkey) has the commands for
the first enrollment. `POST /v1/broker/enrollments` with the body
`{"operator": "NAME"}` starts it. The call needs the value of
`PVE_BROKER_ENROLLMENT_KEY` in the header `X-Broker-Enrollment-Key`, and
`PVE_BROKER_ENROLLMENT_ENABLED=true`. The operator then opens the page
`/v1/broker/enroll/{enrollment_id}` with the ID from the reply. Registration and
authentication verify the stored challenge, RP, origin, user presence and user
verification with the WebAuthn library. Bootstrap consumption and passkey counters persist in SQLite;
restarts or key rotation do not create another initial-enrollment entitlement.
A new enrollment replaces an open one. If the broker refuses an authenticator, the
enrollment stays open for another one until its deadline, 5 minutes after the start.
After the first passkey, or after a revocation or a recovery on the host, each
enrollment link answers `enrollment bootstrap is unavailable`. Disable enrollment
after provisioning; you can then also remove the enrollment key. The [host command](database.md#show-the-admins-revoke-a-passkey-and-end-sessions)
revokes a passkey, and [recovers an admin](database.md#recover-an-admin) who has no
usable passkey. In the browser, the [Security page](#security-page-security) can also
add, rename and revoke a passkey.

The enrollment and a recovery offer these algorithms, in this order: ML-DSA-87, ML-DSA-65,
ML-DSA-44, RS256, ES256 and EdDSA. The authenticator selects the first one that
it supports. Many authenticators support only ES256 or EdDSA today. The broker
refuses a new key that does not match its algorithm, and an RSA key with less
than 2048 bits. The page then tells the person to use another authenticator, and
the log of the service has the reason. This check is only for a new passkey. A
present passkey continues to work, whatever its algorithm is.

Each click on an approval page starts a new challenge. It is valid for at most
5 minutes, and only for that request with its content at that time. A request
has at most 20 open challenges, so two operators can open the same page. A
challenge for the sign-in to the console is valid for 2 minutes. It cannot
approve a request, and a challenge for an approval cannot start a session. The
first attempt with a challenge uses it up, also if the broker refuses the
attempt. The operator then clicks again. The audit log keeps an event
`passkey_ceremony_refused` with a fixed reason, and no data of the passkey.

Each passkey belongs to an admin. Only an active passkey of an active admin can
sign in or approve. The broker checks this again in the transaction that stores
the approval. The approval stores the admin and a SHA-256 reference of the
passkey, not only the name. The broker refuses a user handle that does not
belong to the admin, and a passkey that was used in a page embedded in another
origin. Some authenticators return no user handle, and that is permitted.

Agent requests use `POST /v1/broker/requests`; identity is not taken from its
body. Browser approval returns only `{"status":"approved"}`, never a lease
or certificate. The same authenticated agent can fetch its lease and make one
certificate fetch. Altered keys, other identities, expired requests and replay
fail. Only valid Ed25519 SSH request keys are accepted; this is separate from
the operator's WebAuthn key algorithm.

The browser status endpoint reports the state of the authorization. For PVE it
also returns `report_state`, the result that the worker claims. This is not proof
of an execution.
Recipients of an opaque approval URL can deny a pending request without a
passkey; denial grants no authority. Approval, denial, the completion of an
enrollment, both calls of the recovery page and each `POST` of the Security page
require an `Origin` header that
matches the configured origin. A browser sends it, and a proxy must not remove
it. After the approval, a denial is not possible, but an admin can
[withdraw the approval](#withdraw-an-approval). Protect these URLs against unwanted cancellation and metadata disclosure. There is no
authenticated generic execution-outcome API yet.

### Hold after an approval

A worker or an executor picks up an approval after some seconds. So that an admin has time to
[withdraw](#withdraw-an-approval) a wrong approval, the approval of a sensitive operation starts
with a hold. During the hold, nobody can pick up the request: the broker gives no lease, no
certificate and no grant, and the work lists do not have the request.

`PVE_BROKER_APPROVAL_HOLD_SECONDS` gives the length, for both providers. The default is 15
seconds and the maximum is 30. With `0`, there is no hold. The service reads the setting at its
start. The approval stores the end of its hold, so a later change of the setting does not change
it. The broker counts whole seconds and never makes the hold shorter than the setting, so the
hold can be up to one second longer.

The severity that the approval page shows for the operation decides:

| Operation | Hold |
| --- | --- |
| PVE: `ct.start`, `ct.snapshot` | No |
| PVE: `ct.reboot`, `ct.shutdown`, `ct.stop`, `ct.snapshot_prune` and each action that the page does not know | Yes |
| UniFi: a new rule, which is always disabled, a new traffic list, and each other update of a rule | No |
| UniFi: an update that enables a rule, removes a filter or has a warning of the level `danger`, a reorder, a change of a traffic list, and each deletion | Yes |
| UniFi batch: if a step deletes or enables a rule, removes a filter or has a warning of the level `danger`, or if the batch changes the order | Yes |

**For the operator:** the approval page says before the approval that a hold applies and how long
it is. After the approval, it shows the time that is left next to **Withdraw approval**, and then
the usual text about the pickup. The [console](#operator-history-console-) shows `On hold until`
with the time. No control ends the hold early. The event of the approval in the audit log has
`on hold until` with the time in Unix seconds. The end of the hold has no event.

**For the agent:** the `status` stays `pending` during the hold, and
`approval_held_until` gives the first second in which a pickup is possible. Then the `status`
is `approved`. The agent of a PVE request can still
[cancel](#request-limits) it during the hold. A worker, a bridge or an MCP server of 0.16 needs
no change.

**The delay:** each held operation starts later by the length of the hold, and up to one more
interval of the worker or the executor. The time for the pickup begins after the hold:

- UniFi: 90 seconds, as without a hold.
- PVE: at least 60 seconds, but never later than 60 seconds after the deadline for the decision,
  because a worker does not ask after that. Only an approval in the last seconds before this
  deadline has less: at least 30 seconds with a hold of 30 seconds, and 45 seconds with the default.
  The worker must ask in this time. The time between two questions is its interval
  (`PVE_WORKER_POLL_INTERVAL`) and the time of its calls to the broker, at most 15 seconds each.
  Keep the default interval of 5 seconds: it is sufficient, also if one call takes its complete
  limit. A worker runs one operation at a time, so a long operation for another request can use
  up this time. Then the request expires and nothing runs, as without a hold.
  The clocks of the broker and the agent host must agree: a worker whose clock is ahead stops
  earlier, which makes this short time shorter.

### Withdraw an approval

An admin can withdraw an approval until its pickup, and always during the [hold](#hold-after-an-approval). The pickup is the certificate of a
worker, or the claim of a PVE or UniFi executor. A worker that has only the lease did not
pick up the request, and then gets no certificate.

1. Sign in to the [console](#operator-history-console-). The session is necessary because the
   audit log names the admin who withdrew the approval. A denial needs no session, but it
   ends only a request that has no authority yet.
2. Select **Withdraw approval** in the row of the request or on its approval page, and
   confirm. No passkey is necessary, because this only takes authority away. Each admin
   can do it, not only the one who approved.

The control exists only during the hold and while the request waits for the pickup. It sends `POST` to
`/v1/operator/requests/{request_id}/withdrawal` with the `Origin` header, for both providers.
The limit is 60 calls per minute for each address and URL path. The replies are:

| Case | Reply |
| --- | --- |
| The approval is withdrawn | 200 with `request_id` and `status` `cancelled` |
| The origin is wrong or missing | 403 `access_denied` |
| There is no session, also for an agent | 401 `authentication_required` |
| The ID is not a UUID | 422 `invalid_request`, also without a session |
| No request has this ID | 404 `request_not_found` |
| The approval was picked up | 409 `request_state_conflict`. The text says that the operation can already run. Check its result on the target |
| The pickup deadline is over | 409 `request_expired` |
| The request is pending, denied or already cancelled, also by an earlier withdrawal | 409 `request_state_conflict` |

The withdrawal is final: the operation needs a new request. If it arrives at the same time
as the pickup, only one of them succeeds, and the other one gets 409. The request has the
status `cancelled`, as after a cancellation by the agent, but its `pickup_state` is
`withdrawn`, for the agent and on the pages. The audit event is `approval_withdrawn` for PVE
and `unifi_approval_withdrawn` for UniFi, with the name of the admin. A PVE worker that
already read the status `approved` usually ends with the local status `error`, because the
broker refuses the lease or the certificate.

### Browser security headers

Every HTML page has a `Content-Security-Policy` with a new nonce for each
response. The browser runs only the script and style of the page itself, and no
site can put the page in a frame. The pages also send `X-Frame-Options: DENY`,
`X-Content-Type-Options: nosniff`, `Cross-Origin-Opener-Policy: same-origin`,
`Referrer-Policy: no-referrer`, `Cache-Control: no-store` and a
`Permissions-Policy` that limits passkey creation and use to the origin of the
broker. Do not replace these headers in the TLS frontend, and do not let it add
scripts to the pages.

### Operator history console (`/`)

`GET /` serves a passkey-gated console listing pending and historical
requests across PVE and (when enabled) UniFi. Unauthenticated requests to `/`
receive only the sign-in screen with no request IDs, targets, counts, or rules;
`GET /v1/operator/requests` returns `401`.

Signing in via `POST /v1/operator/session/options` and
`POST /v1/operator/session` requires a matching `Origin` header, consumes a
single-use WebAuthn challenge, verifies an enrolled passkey with user
verification required, and issues a server-stored session token in an
`HttpOnly`, `SameSite=Strict` cookie (`__Host-broker_session` with `Secure`
over HTTPS). `POST /v1/operator/logout` revokes the session server-side and
clears the cookie. The session ends when its passkey or its admin is not active.

The session gives access to the history and can mark an
[unknown outcome](#unknown-outcomes) as checked, with `POST` to
`/v1/operator/requests/{request_id}/checked` and the matching `Origin` header. It can also
[withdraw an approval](#withdraw-an-approval). It
can do nothing else without a passkey. The console shows a signed-in admin the
version of the service that runs and the
[versions of the components](#versions-of-the-components). No reply without
authentication contains a version. Approving any request
still requires a fresh per-request, digest-bound passkey assertion, and direct
approval URLs remain reachable without signing in first. A PVE row shows the
state and the code that the worker reported, with the words `reported by the
worker, not verified`. Without a report, it shows `no report yet` when the worker
announced one, or `no report, and the worker did not announce one`. For the result
of an executor, the words are `reported by the executor`. The approval page shows
the same. A report never has the colour of success, because the broker
does not observe a PVE execution. UniFi rows report approval status separately
from executor-reported execution outcomes.

An open approval page shows a report that arrives after the pickup, when the
worker announced it. The page asks every 15 seconds while it is visible, until
the first report or until 30 minutes after the page was loaded. Load the page
again to see a later change, for example two reports that differ.

If no admin has an active passkey, nobody can sign in, and the console names the next step:
the bootstrap enrollment on a new installation, or the
[recovery on the broker host](database.md#recover-an-admin) after the bootstrap is closed.

`PVE_BROKER_LABELS_FILE` uses the shape
`{"version": 1, "containers": {"9001": "app-example"}}`. Unreadable files,
extra keys, non-integer versions, non-positive or non-decimal container keys,
and empty or overlong labels fail closed at startup.

### PVE executor routes

These routes exist only with `PVE_BROKER_EXECUTORS_JSON`. They accept only an identity and address
from that setting. Each other caller gets 403 `access_denied`, which does not show if a request exists.
The checks of the [request body](#request-bodies) come before this one, for each caller: a body that is too
large gets 413, and a body that is not valid JSON gets 422. These replies also do not show if a request exists.
No released part creates a request for an executor yet.
The package includes the opt-in API-only `privilege-broker-pve-executor` command (built on
`privilege_broker.pve.executor_client`, `executor_backend` and `executor_loop`) for these routes.

- `GET /v1/pve/work` gives at most 20 `candidates` that the present policy permits. Each one has only
  `request_id`, `action`, `target_kind`, `target_id`, `arguments_digest` and `expires_at`. It also gives at
  most 20 `recover_ids`: claims of this executor whose grant ended without a result.
- `POST /v1/pve/requests/{request_id}/claim` reserves one approved request and replies with `grant`,
  `signature` and `proposal`. The `pve-grant-v1` grant lasts at most 90 seconds. Each later claim gets
  409, also from the same executor, and there is never a second grant.
- `GET /v1/pve/requests/{request_id}/recovery` is for a claim whose grant ended without a result, and only
  for the executor that made it. It changes nothing, gives no grant and permits no new execution. The reply
  has the `proposal`, after a check of its digest, and `read_back_permitted`. Before the end of the grant,
  with a stored result and for each other executor, the reply is 409 `request_state_conflict`.
- `POST /v1/pve/requests/{request_id}/result` stores the result from the executor that made the claim. The body
  has only a `state` (`succeeded`, `failed`, `refused` or `uncertain`) and a `code` of at most 64 uppercase
  letters, digits and underscores, which starts with a letter. `CONFLICTING_REPORTS` is reserved. The reply has
  `request_id`, `state`, `code` and `reported_at`. Without a claim of this executor, it is 409 `result_conflict`.

`read_back_permitted` is true only if the present policy permits the operation and the executor reports the
capability for it. With false, the executor must not read the target. It then reports from its own records and
its own task, or `uncertain`. A changed policy does not refuse the recovery, because the operation can already have run, and only
this executor can report it. For the same reason, the result needs no policy, capability or recovery. If the
stored proposal is damaged, the recovery gives 409 `digest_mismatch`, and the executor can still report.

The first result writes the audit event `pve_execution_result`. The same result again gives 200 and changes
nothing. A different one gives 409 `result_conflict`, makes the outcome `uncertain` for good with the code
`CONFLICTING_REPORTS`, and writes `pve_execution_result_conflict` with both results. An uncertain result opens an
[unknown outcome](#unknown-outcomes). A late result is stored as long as the request exists. It does not close an
open case, and it does not open a checked one again.

The header `X-PVE-Executor-Capabilities` has a comma-separated part of `ct.lifecycle`, `ct.snapshot`,
`vm.lifecycle`, `vm.snapshot` and `node.service`. Without it, the value is `ct.lifecycle`. Work,
claim and recovery read the header, and an empty, unknown or repeated one gets 400. The result route ignores
it. A capability only limits what the executor finds and can claim. For the recovery, it only changes
`read_back_permitted`. The policy still decides. A TLS frontend that does not forward all headers, such as the sample of the
[first installation](first-installation.md), must also forward this one.

### Versions of the components

The worker, the bridge, the MCP server, and companion UniFi clients can report their
version when they contact the broker. A signed-in admin sees them in the console under
`Components`: for each agent identity, the last version of each component and the time
of its last call.

| Header | Sent by | Value |
| --- | --- | --- |
| `Component-Version` | Worker, bridge command, PVE executor, or companion UniFi client, with each call | `worker/`, `bridge/`, `pve-executor/`, `unifi-mcp/`, or `unifi-executor/` and the version, for example `worker/1.2.3` |
| `Mcp-Server-Version` | Bridge command, when an MCP server started it and gave its version | The version, for example `1.2.3` |

- A version is a claim of the component. The broker does not verify it, and it has no
  effect on a permission, a limit or a reply. It is not in the audit log or the metrics,
  which have only the time of the last call of `worker`, `bridge`, `mcp_server`, or `pve-executor`.
- `unknown` means that the header was missing or its value was not usable. A usable
  version has 1 to 64 letters, digits or characters of `.+!_-`. An older component or an
  unrecognized client name is `unknown`.
- Only an authorized call from a verified agent identity makes a console entry; a missing or
  mismatched component name (including one from another role) still records `unknown`, while a
  named component version and its `last_calls` timestamp are recorded only when the component
  name matches the caller's role. `Mcp-Server-Version` is recorded only with
  `Component-Version: bridge/`. The service keeps the last 200 entries in memory. After a
  restart, a component is missing until its next call. The worker command also calls without a
  request, [about every 30 seconds](#agent-bridge-and-worker). The bridge calls only when it is
  used.

The TLS frontend must pass both headers on the agent port. The
[nginx example](../examples/frontend/nginx.conf) and the
[Caddy example](../examples/frontend/Caddyfile) do this. If you have a frontend from an
earlier release, add the lines for these two headers from the example. Without them, all
calls work and all components are `unknown`.

### Security page (`/security`)

`PVE_BROKER_ADMIN_MANAGEMENT_ENABLED=true` enables the page, and the console then has a
link to it. Without the setting, which is the default, its paths reply like paths that do
not exist, and everything else works.

#### Before you enable it

1. [Make a backup](database.md#check-for-work-and-make-a-backup). Also keep the backup
   from [before the upgrade](database.md#upgrade): releases 0.8.0 and 0.9.0 need it for a
   [rollback](#backup-recovery-and-rollback). Keep each passkey from before the upgrade in
   its authenticator until you are sure that you need no rollback.
2. Make sure that you have access to the broker host, and that you can run
   [`privilege-broker-admin`](database.md#show-the-admins-revoke-a-passkey-and-end-sessions)
   there. It is the only way back if no passkey works. Try a
   [recovery](database.md#recover-an-admin) before you need one. It revokes the earlier
   passkeys of that admin, so use another authenticator and keep the earlier one.
3. Read [authenticator support](#authenticator-support).
4. Set `PVE_BROKER_ADMIN_MANAGEMENT_ENABLED=true` and restart the service.
5. Soon after, [add a second passkey](#add-replace-or-revoke-a-passkey) on another
   authenticator. Do not use one that keeps an earlier passkey of yours: the new passkey
   can overwrite it. A second admin helps too, because each admin can revoke a passkey of
   another one.

To switch the page off, remove the setting and restart the service. This changes no data.
Admins and passkeys that you added continue to sign in and approve, and the host command
and the recovery still work.

#### Authenticator support

**Many authenticators create only ES256 passkeys, and by default the broker refuses ES256
for a passkey that an admin adds or an invited person registers.** For these passkeys it
offers ML-DSA-87, ML-DSA-65, ML-DSA-44, ES384 and RS256, in this order.
`PVE_BROKER_PASSKEY_LEGACY_ALGORITHMS=true` adds ES256 and EdDSA at the end of the list.
Restart the service after you set it. An invitation that is already open keeps its list, so
cancel it and make another one. The setting does not change the
[enrollment or a recovery](#enrollment-and-approval), which always offer ES256 and EdDSA,
or a present passkey.

A password manager that creates only ES256 passkeys cannot add a passkey on the Security
page, or register one with an invitation, without
`PVE_BROKER_PASSKEY_LEGACY_ALGORITHMS=true`. The Bitwarden browser extension is such a
password manager by default, according to its
[public source](https://github.com/bitwarden/clients), read on 2026-12-25. The installed
version can differ.

The browser trial of the page, [`scripts/browser_admin_flow.py`](../scripts/browser_admin_flow.py),
also runs in CI. It uses only Chromium with virtual authenticators. It does not show that a physical
authenticator, a password manager or another browser works. Test yours.

This table shows the reported support for ML-DSA, checked on 2026-12-23. "Reported" means
only one [secondary source](https://www.corbado.com/blog/are-passkeys-quantum-safe).

| Authenticator | Creates passkeys with ML-DSA |
| --- | --- |
| 1Password 8.12.44 and later | Yes, except on iOS and through the native macOS autofill extension ([vendor](https://1password.com/blog/post-quantum-passkeys)) |
| YubiKey | New model: beta only, not for production ([vendor](https://www.yubico.com/pqc-beta-program/)). Version 5 and earlier: reported no |
| Dashlane | Reported yes |
| Google Password Manager, Apple Passwords, Windows Hello | Reported no |
| Others | Unknown |

#### What the page does

The page uses the session of the console. It shows the active admins and who invited
them, the open invitations, the passkeys with their algorithm, the sessions that are valid, and the latest 20 changes with the state of
their [notice](#notices-of-identity-changes). For ES256 and EdDSA it recommends a
replacement, but such a passkey continues to work. The page never shows a public
key, and it shows a token only one time, in the link of a new invitation. The passkey
options contain credential IDs, because WebAuthn needs them, but the page does not show
them: those of the signed-in admin to confirm a change, and those of all active passkeys
to add a new one. The registration page also gets those of all active passkeys, so a person
with an open invitation link can read them. They give no access. A removed admin and a
revoked passkey are only in the latest changes.

| Change | Permitted for |
| --- | --- |
| Rename an admin or a passkey | The admin who owns the name |
| Add a passkey | Each admin, only for the own identity, up to 10 passkeys |
| Revoke a passkey | Each admin, also for another one. Another passkey must confirm it. Nobody can revoke the last passkey of an admin here |
| Invite a person, cancel an invitation or confirm a new admin | Each admin, also for an invitation of another one. At most 20 admins and 5 open invitations |
| Remove an admin | Each admin, also for the own identity. Nobody can remove the last admin with a passkey |
| End one session, all sessions of one admin, or all sessions | Each admin, also for the own session |

A session alone changes nothing. The broker stores the proposed change and shows its own
summary of it. The admin then confirms exactly this change with a passkey, within
5 minutes. The broker refuses it if another change was applied meanwhile, and the admin
must look again. An applied change commits together with its event and audit row, and then
gives one [notice](#notices-of-identity-changes). If the reply is lost, the change can be
applied: load the list again before you repeat it. The end of a session does not recall
an approval that is already given: [withdraw it](#withdraw-an-approval).

| Route | Effect |
| --- | --- |
| `GET /security` | The page, without data |
| `GET /v1/operator/security` | The data of the page |
| `POST /v1/operator/passkeys/options` | Starts the registration of a new passkey. It replaces the earlier one of the same session |
| `POST /v1/operator/passkeys/complete` | Stores the new passkey without authority |
| `POST /v1/operator/changes` | Proposes a change. A new proposal replaces the earlier one of the same session |
| `POST /v1/operator/changes/{change_id}/apply` | Applies the change with the assertion of a passkey |

Only the page of the same release uses these routes. Their format can change. Each
`POST` with a valid body checks the `Origin` header before the session, and replies with
HTTP 403 and `access_denied` if it is not the origin of the broker. Then, without a valid
session, all except the page reply with HTTP 401 and `authentication_required`.

#### Invite or remove an admin

1. Select **Invite an admin**, enter the name of the person and confirm with your passkey.
   The page shows a link one time. The broker stores only its hash. If you lose the
   link, or the reply does not arrive, cancel the invitation and make another one.
2. Send the link only to this person, who must be able to reach the operator routes. The
   person registers a passkey and sees a comparison code. The passkey has no authority.
3. Get the code from the person through another channel than the one for the link, for
   example a call in which you know the voice. The code shows that this person, and not a
   person who took the link, registered the passkey.
4. Select **Confirm** at the invitation, enter the code, read the summary and confirm with
   your passkey. Only then is the person an admin, with the same rights as you. The
   person signs in at the console.

All steps together must end within 24 hours. A wrong code changes nothing: check it for a
typing error and enter it again. If the person reads the same code again, or sees that the
link is already used, another person possibly used the link: cancel the invitation. The
invitation also ends if the admin who created it is removed.

The removal of an admin ends all passkeys, sessions and open invitations of this admin in
one step, and the summary shows their number. It does not recall an approval that is
already given, which stays valid until its deadline or until an admin
[withdraws](#withdraw-an-approval) it. An open [recovery](database.md#recover-an-admin)
from the host stays too. Admins that the removed admin invited before also stay: look at
"Invited by" in the list if you do not trust them.

#### Add, replace or revoke a passkey

1. Select **Add a passkey**. The authenticator creates it, and the broker stores it
   without authority.
2. Give it a name, and read the summary. It names the algorithm and the fingerprint of
   exactly this key.
3. Confirm with a present passkey. Only then can the new one sign in and approve.

You have 5 minutes for the creation, and 10 minutes for all steps together. If you stop
before step 3, delete the new passkey in the authenticator.

To replace a passkey, add another one, sign in with it, and then revoke the old one. An
authenticator that already has a passkey of the broker cannot add a second one. To change
the algorithm on your only authenticator, first add a passkey on a second authenticator.
If a passkey is stolen, see [a stolen passkey](#a-stolen-passkey).

#### Backup, recovery and rollback

- **Backup:** [make one](database.md#check-for-work-and-make-a-backup) after a change of
  admins or passkeys. A restored backup does not contain what you added after it.
- **Recovery:** if an admin has no usable passkey, [recover the admin](database.md#recover-an-admin)
  on the broker host.
- **Rollback:** first [switch the page off](#before-you-enable-it). If you must run an
  earlier release, read [return to an earlier release](database.md#return-to-an-earlier-release).

| Rollback | Effect |
| --- | --- |
| Release 0.7.0 or earlier, on the same database | It starts. Each active passkey signs in and approves, except an [ES384](#authenticator-support) passkey in release 0.6.2 and earlier. Revoked passkeys and those of removed admins stay refused. There is no Security page |
| Release 0.8.0 or 0.9.0, on the same database | It does not start. [Restore the backup](database.md#restore-a-backup) from before the upgrade |
| A restored backup | Passkeys that were revoked, admins who were removed and sessions that were ended after the backup are valid again. Passkeys and admins that were added after it are gone |

After you restore a backup, and before the service is reachable:

1. Follow [restore a backup](database.md#restore-a-backup). It ends all sessions.
2. Run `list` with the host command of the newer release. Revoke each passkey that must
   not be active, also each passkey of an admin who was removed. The last passkey of an
   admin needs `--last`.
3. If no passkey that you can use remains, an earlier release has no way in. Stay on the
   newer release with the page switched off, and [recover an admin](database.md#recover-an-admin).

**ES384:** release 0.6.2 and earlier cannot verify it, so such a passkey does not work
there. Keep a passkey with another algorithm for each admin until you are sure that you
need no rollback. The page tells you when you add a passkey with ES384, and when you revoke
the last one with another algorithm. `privilege-broker-admin list` shows the algorithms. If
only ES384 is left, [recover the admin](database.md#recover-an-admin) on the host before the
rollback. An authenticator cannot register again while its passkey is active. To use the
same authenticator, first [revoke](database.md#show-the-admins-revoke-a-passkey-and-end-sessions)
its ES384 passkey, with `--last` if it is the last one of the admin. Nobody can sign in
with it until the recovery is finished.

#### A stolen passkey

If you suspect that a passkey is stolen, act at once. To stop each pickup first,
[close the service](#closed-state). The page and the console then do not answer, so use only
the host command. Each action on the page or in the console below applies only while the
service is open.

1. **Revoke the passkey.** On the page, confirm with another passkey, or ask another admin.
   If it is the last passkey of its admin, another admin can remove that admin. On the host,
   use [`revoke`](database.md#show-the-admins-revoke-a-passkey-and-end-sessions), with
   `--last` for a last passkey.
2. **End the sessions.** The revocation ends the sessions that this passkey opened. Also
   select **End all sessions of all admins**, or run `privilege-broker-admin sign-out --all`.
3. **Check what the thief changed:** passkeys, invitations and admins. Use `list` on the
   host, or the latest changes on the page. The [notices](#notices-of-identity-changes) and
   the [audit log](#audit-export) show the changes too. Revoke, cancel or remove each one that you do
   not trust. If you cannot, for example because the thief removed you,
   [recover an admin](database.md#recover-an-admin) with `--remove-others`.
4. **Check the approvals that are not picked up.** The console at `/` shows them as
   `On hold until`, `Waiting for worker` or `Waiting for executor`, with the name of the admin who approved.
   A revocation does not end them. [Withdraw](#withdraw-an-approval) each approval that this
   passkey gave, or that you do not trust. Without a withdrawal, each one ends as follows:

| Approval | Ends |
| --- | --- |
| PVE | The pickup ends 5 minutes after the request was created, or 60 seconds after the approval or its [hold](#hold-after-an-approval), whichever is later. After a hold, it ends at the latest 6 minutes after the request was created. That is at most 5 minutes after the approval |
| UniFi | The pickup ends 90 seconds after the approval or its hold. A grant that was picked up ends 90 seconds after the pickup |

A pickup can come before your withdrawal. Only a [closed](#closed-state) or stopped service
prevents each pickup, but it also refuses the withdrawal. To let the approvals expire, keep
the service closed or stopped until 5 minutes after you revoked the passkey. A recovery needs an open service. The broker cannot recall an operation that was
already picked up: check its result on the target.

## UniFi firewall approvals

The optional UniFi provider uses the broker's enrolled passkeys and durable
database. The companion UniFi Network MCP server and executor live in
[`mikomiel/unifi-agent-mcp`](https://github.com/mikomiel/unifi-agent-mcp), which
reports `unifi-mcp/` and `unifi-executor/` component versions. Set
`UNIFI_BROKER_POLICY_FILE` to a JSON file with the following fields.

- `requesters` maps requester certificate subjects to an address or an array
  of observed addresses.
- `executor` and `executor_sources` identify the one executor and its
  allowed observed addresses.
- `targets` (optional when `traffic_list_sites` is non-empty, default `[]`)
  lists allowed objects with `site_id`, `source_zone`, and `destination_zone`
  UUIDs for firewall policy (`create`, `update`, `delete`) proposals.
  Configure only intended data zone pairs.
- `allow_reorder` (optional boolean, default `false`) explicitly opts in to
  zone-pair policy ordering (`reorder`) proposals and `policy_batch` proposals
  with non-null `after_order` for the zone pairs in `targets`. Leaving it
  omitted or `false` restricts `targets` to `create`, `update`, `delete`, and
  `policy_batch` proposals with `after_order: null`. Setting `allow_reorder` to
  `true` requires non-empty `targets`.
- `traffic_list_sites` (optional, default `[]`) lists site UUIDs where
  site-scoped traffic-matching-list proposals (`traffic_list_create`,
  `traffic_list_update`, `traffic_list_delete`) are permitted. Leaving it
  omitted or empty refuses all traffic-matching-list proposals. At least one of
  `targets` or `traffic_list_sites` must be non-empty. Traffic-matching lists
  are site-wide: editing a shared list affects every policy on that site that
  references it, including policies outside the zone pairs listed in `targets`.
- `request_retention_seconds` (optional strict integer, default `2592000` / 30
  days, bounds `3600` to `315360000`) bounds how long terminal or expired rows
  stay in `unifi_broker_requests`. Booleans, floats, strings, and out-of-range
  values fail policy validation.
- `labels` (optional object with `sites` and `zones` UUID-to-string maps,
  default empty) supplies deployer-owned display names for approval pages,
  history rows, and Discord notifications. Raw UUIDs always remain visible
  alongside labels, and labels never grant authority.

Keep requester and executor certificate subjects distinct from each other and
from the PVE clients. The trusted TLS frontend supplies the verified client
identity and observed address using the broker's existing mTLS headers.
Bind the broker behind that frontend on loopback.

Set `UNIFI_BROKER_OPERATOR_PROXY_TOKEN` to a dedicated random secret with at
least 32 characters, or name a [private file](#private-secret-files) with it in
`UNIFI_BROKER_OPERATOR_PROXY_TOKEN_FILE`. The frontend authenticates the operator before routing a
UniFi approval page, status poll, or passkey request. It strips incoming
`x-unifi-broker-operator` values and supplies its own header from the shared
secret on those authenticated routes. Serve the pages on the configured
WebAuthn origin. The provider accepts an encoded proposal up to 32 KiB; see
[request bodies](#request-bodies) for the limit of the complete request.

Requester routes start at `/v1/unifi/requests`. `GET /v1/unifi/requests` lists
the authenticated requester's own requests matching both its mTLS identity and
observed source address, newest first, returning `{"requests": [...]}` with only
non-secret summary fields (`request_id`, `operation`, `status`,
`execution_state`, `created_at`, `expires_at`, `pickup_deadline`, and `result`).
It accepts optional `status` (`pending`, `approved`, `denied`, or `expired`,
matched against effective status including unclaimed expiry; a request on
[hold](#hold-after-an-approval) is `pending`) and `limit`
(`1` to `100`, default `20`, applied after effective-status filtering);
invalid query values fail with `422`. A
[withdrawn](#withdraw-an-approval) request has the status `cancelled`; the list shows it only without
the `status` filter. `GET /v1/unifi/requests/{id}` reads one request for the same requester and
source, including full `result.batch` details (`created_policy_ids`,
`updated_policy_ids`, `deleted_policy_ids`, and `steps`) for `policy_batch`
requests. `GET /v1/unifi/requests` returns compact `result.batch` counts only
(`reorder_status`, `steps_total`, `steps_attempted`, `steps_verified`, and
`failed_step_index`) and omits `steps` and per-policy ID lists so list
responses stay under 64 KiB even at `limit=100`. An executor can list approved IDs
at `/v1/unifi/work`, then claim a request once through
`/v1/unifi/requests/{id}/claim`. On `/v1/unifi/work`, `/claim`, and
`/recovery`, an executor declares its supported operation classes in the
`X-UniFi-Executor-Capabilities` header as a comma-separated subset of `policy`,
`reorder`, `traffic_list`, and `policy_batch`. Omitting the header defaults to
`policy` (`create`, `update`, `delete`) so an unupgraded executor cannot
discover or consume a `reorder`, `traffic_list_*`, or `policy_batch` approval
during a mixed-version rollout; sending an empty, unknown, or repeated
capability header fails closed with `400`. Internally, `policy_batch` uses two
scope keys (`batch:{site}:{src}:{dst}` when `after_order` is `null` and
`batch_reorder:{site}:{src}:{dst}` when `after_order` is non-null) so disabling
`allow_reorder` gates batch reordering fail-closed across submission, work,
claim, and recovery. The claim response contains the proposal, its signed
Ed25519 grant (`unifi-firewall-approval.v1`, TTL up to 90 seconds), and a
base64url signature. An approved request can be claimed for 90 seconds after
approval or its [hold](#hold-after-an-approval), and the grant expires 90 seconds after the claim. The claimed
executor reports an outcome at `/v1/unifi/requests/{id}/result`; repeating the
same outcome is idempotent. For `policy_batch`, `result.batch` is mutually
exclusive with `observed_policy_id` and `observed_list_id`, is required on
`succeeded` and `uncertain` results (optional on `refused` and `failed`), bounds all arrays
to at most 20 items, and accepts `UNIFI_BATCH_PARTIAL_UNCERTAIN` while opening
an unknown-outcome case on `uncertain`. A claimed request with an expired grant
and no result reports uncertainty to its original requester. The executor can retrieve such a proposal through the
read-back-only recovery route. The recovery route returns the proposal without
an execution grant.

The [maintenance task](#maintenance) deletes old rows from
`unifi_broker_requests`, at most 100 in each transaction, until no eligible row
is left. Eligible rows are strictly at least
`request_retention_seconds` past their deadline: unclaimed rows in `pending`,
`approved`, `denied`, `expired`, or `cancelled` with `expires_at <= now - retention`, and
claimed rows with `max(expires_at, claimed_at + 90) <= now - retention` that have a
recorded `result` or a checked [unknown outcome](#unknown-outcomes). Active rows,
recently terminal rows, unknown statuses, claims without a result that are not
checked, and open unknown outcomes are never deleted. This retention does not delete
`broker_audit_events` rows; only the [audit retention](#audit-retention) does.
Each transaction that deletes requests appends one `unifi_requests_pruned` audit
record under `unifi-retention`.

## Agent bridge and worker

The bridge and worker are libraries with explicit configuration only. They read
no environment variable and carry no built-in address, path or identity, and a
missing value fails closed. The [worker command](#worker-command) maps the
environment onto the worker; other deployment adapters can supply their own
mapping.

```python
from pathlib import Path
from privilege_broker.pve.bridge import ApprovalBridge, BridgeConfig
from privilege_broker.pve.client import BrokerClient, BrokerClientConfig
from privilege_broker.pve.worker import WorkerConfig, process_pending_once

client = BrokerClient(
    BrokerClientConfig(
        broker_url="https://broker.example.test",  # required https:// URL
        cert_path="/etc/example/agent-cert.pem",  # required mTLS client certificate
        key_path="/etc/example/agent-key.pem",  # required mTLS client key
        ca_path="/etc/example/broker-ca.pem",  # optional trust root
    )
)
bridge = ApprovalBridge(
    BridgeConfig(
        state_dir=Path("/var/lib/example-broker"),  # holds input/ results/ keys/ reports/
        public_url="https://broker.example.test",  # approval-page base URL
        requester="example-agent",  # 1-100 characters
    )
)
worker_config = WorkerConfig(
    state_dir=Path("/var/lib/example-broker"),
    targets=("ops@node-a", "ops@node-b:2222"),  # tried in order
    ssh_port=8922,  # for each target without its own port
    known_hosts_path="/etc/example/known_hosts",  # pinned host keys
    poll_interval=5,
    ssh_timeout=240,
    expiry_grace=60,
)
```

With `component="worker"` or `component="bridge"` in `BrokerClientConfig`, the client
reports its [version](#versions-of-the-components). The two commands set it.

The client connects directly to the configured HTTPS endpoint with environment
proxies disabled. It rejects every redirect, including same-origin redirects,
rather than forwarding the mTLS context or accepting a downgrade to HTTP.
The client reads at most 16 KiB of an HTTP error body to find the code of the
refusal, and the error message contains at most 1024 characters of it. It then
closes the response without reading the rest, also when a body read fails.
Interrupted response framing is a transient availability failure. For fixed
lengths, the client checks `Content-Length` against the body actually read;
chunked framing remains the transport's responsibility. Invalid lengths and
declared bodies above the size bound are final unusable responses. If an HTTP
error status is already known, that status keeps its retry/final classification
even when the detail stream is truncated. Other HTTP protocol errors and JSON
decoder failures, including integer-conversion limits, become final unusable
responses rather than unhandled exceptions that stop the worker.

`bridge.request_mutation(action, ct_id, reason, client)` validates the typed
action, target and reason. It creates an ephemeral Ed25519 key exclusively
with mode `0600`, creates the broker request and writes a private temporary
input file. Only a complete, flushed JSON file is renamed to
`input/{request_id}.json`, so the worker cannot read a partial publication.
The method returns the `approval_url`; `bridge.read_status` returns the worker
result, `pending` or `unknown`.

Before it returns the link, the bridge compares `ssh_fingerprint` in the reply with
the key that it made. If the fingerprint is different or missing, the bridge tries
once to cancel the request and raises an error. It writes no input file, so the
worker never uses this request.

The bridge sends a new `Idempotency-Key` with each create call. When the reply is
lost (a network error, a timeout or HTTP 502, 503 or 504), it repeats the call
once with the same key and the same SSH key. The reply can then be a request that
the operator has already approved. When the second call also fails, the bridge
raises `BrokerUnavailable`, also after a refusal such as 403 or 429: the first call
can have created a request. A clear refusal of the first call is not repeated.

A broker that does not know the key ignores it. The repeated call can then create a
second request with the same content. The bridge cannot see this. It returns the
link of the second request, and the worker never uses the first one, which expires.
Upgrade the broker before the bridge to avoid this. If the operator sees two equal
requests, only the link from the bridge leads to the operation.

The bridge gives each call at most 12 seconds, and starts no repetition when 25
seconds are over. The timeout of the client applies when it is shorter. It limits
each wait for the network, not the sum of all waits in one call. The bridge does
not store the key and never uses it again after this one repetition. A key is safe
for [one hour](architecture.md#implemented-source-boundary), because the broker can
delete the first request after that.

If creation or publication fails, cleanup removes the key and temporary input
created by that attempt. An existing key is neither overwritten nor removed.
Cleanup covers failures that return through Python; process termination or a
filesystem that refuses deletion can leave files. The worker deletes
[old leftovers](#leftover-keys-and-temporary-files). Deployers own the protection
and recovery of the state directory.

`known_hosts_path` is the exclusive SSH host-key trust file; the fixed SSH
options disable global known-host files as well as SSH configuration files.

Run exactly one poller per state directory, including calls to
`process_pending_once`. The library has no singleton lock or multi-poller
coordination; the worker command locks its state directory. The worker polls `input/` once per
`process_pending_once(client, worker_config)` call (or forever via `run`).

`run`, and thus the worker command, also reads `GET /v1/broker/lease-public-key` at
the start and then about every 30 seconds, so that the broker
[sees the worker](#versions-of-the-components) when it has no request. This call comes
after the requests and reports of the poll, also when both are due at the same time.
The worker does not use the reply. The call
is made once and waits at most 2 seconds for each step of the connection, or the
timeout of the client when that is shorter. A failure does not stop the worker: it logs
one warning when the contact is lost and one line when it is back. Because this route requires no mTLS identity, a rejection by the broker's identity extractor
(after frontend TLS succeeds) still returns 200 OK: the worker logs no warning while
`last_calls["worker"]` stays `0` (or does not advance). By contrast, a TLS client-certificate
rejection at the frontend prevents the request from reaching the broker and can produce a
worker warning.
A closed service answers 503 and does not record the call. `process_pending_once` and
`--check` do not make this call.
A request past its deadline plus `expiry_grace` is
expired locally without asking the broker, which bounds all retries. Do not set
`expiry_grace` below 60 seconds, because a pickup can end 60 seconds after the
decision deadline. With less, the worker can drop a request that was approved close to it. The library accepts a
smaller value; the worker command refuses it. An input
file that is not a JSON object ends as `error` when it is older than
`expiry_grace`, counted from its modification time. Such a file names no key, so
an ephemeral key that belonged to it stays in `keys/` until it is an
[old leftover](#leftover-keys-and-temporary-files). When a
state file of one request cannot be read, written or deleted, the worker logs the
request and tries it again at the next poll. The other requests continue. In
`input/` and `reports/`, the worker skips a JSON file whose name has other characters
than ASCII letters, digits and hyphens. It logs the name and does not delete the file. Transient
broker failures (network, timeout, HTTP 429/502/503/504) before dispatch keep
the request for the next poll. Final status-poll refusals, including HTTP
401/403/404, finish as `error` and remove the pending input and key rather than
polling until expiry. Unusable status replies that raise an error are also
terminal. HTTP 409 after a lost certificate reply ends the request as `error`
and never requests a second certificate. Dispatch uses fixed non-interactive SSH options
(`BatchMode`, `IdentitiesOnly`, no TTY, pinned known hosts, configured port) and
sends `{"action", "ct_id", "lease", "signature"}` on stdin, preserving the
dispatcher wire contract. A node that does not host the target answers exit 3
with exactly `{"error": "not_on_this_node", "exit_code": 3}`, and the next configured
node is tried with the same certificate. The worker also goes to the next node when a
node [accepts no connection](#a-node-that-is-offline). A transport timeout, capture-limit abort,
capture I/O failure, an outcome that the dispatcher marked as unknown, or any exit status without a valid
dispatcher reply is `unknown`: the remote
operation may have run, so no failover or redispatch is attempted. A request
whose certificate file exists without a result, because the worker stopped
during dispatch, also ends as `unknown` without a broker call. After the result
is published, the worker stores the report, then deletes the keys and then the
input; the next poll finishes these steps after a stop. Stopping the local SSH process does not prove remote cancellation.
Results in `results/{request_id}.json` are
`succeeded`, `failed`, `unknown`, `error`,
`denied`, `cancelled` or `expired`. Worker-generated diagnostics use fixed
phase/status summaries, not arbitrary exception text or upstream HTTP error
details, including transient status, lease and certificate failures. A final
HTTP refusal is reported as `broker status HTTP <code>` or
`broker dispatch HTTP <code>`; other dispatch exceptions become
`dispatch failed`. These summaries do not contain key or certificate material.
Captured executor output remains operational data, not a general secret
scrubber: the trusted executor must not emit credentials.

The worker also makes a report for the broker from each stored result, except for
`denied` and `cancelled`. `reports/{request_id}.json` has a fixed `state` and `code`
and the deadline of the request. The worker sends only the state and the code. It
never sends output, a node name or an error text.

| Local result | `state` | `code` |
| --- | --- | --- |
| Exit status 0 with a valid dispatcher reply for this lease | `succeeded` | `OPERATION_SUCCEEDED` |
| Other exit status with a valid dispatcher reply for this lease | `failed` | `OPERATION_FAILED` |
| Refusal by the dispatcher before it started the operation | `refused` | `DISPATCHER_REFUSED` |
| Each configured node said that it does not have the container | `refused` | `TARGET_NOT_FOUND` |
| The dispatcher marked the outcome as unknown | `uncertain` | `DISPATCHER_UNKNOWN` |
| Timeout, lost connection or no valid dispatcher reply | `uncertain` | `NO_VALID_REPLY` |
| The worker stopped during the dispatch | `uncertain` | `WORKER_STOPPED` |
| At least one node was skipped, and no other node has the container | `uncertain` | `WORKER_ERROR` |
| Any other error or an expiry | `uncertain` | `WORKER_ERROR` |

A valid reply is one complete JSON object with the lease ID, the same exit status and
both outputs. A refusal has only an error and exit status 1. The result of a dispatch
to a node is `succeeded` for `succeeded`, `failed` for `failed` and `refused`, and
`unknown` for `uncertain`. Its member `report` has the same state and code.

Each poll sends the reports after the pending requests. A failed report never changes
the local result and never repeats an operation:

| Answer of the broker | What the worker does |
| --- | --- |
| 200 | Deletes the report file |
| Network error, 429, 502, 503 or 504 | Keeps all reports and tries one of them again later |
| 404 `route_not_found`, from a broker without this route | The same |
| 403, because the broker got no client identity | The same. Correct the proxy configuration |
| Any other 4xx without a `code`, for example from a proxy | The same |
| Other 5xx, with or without a `code`, or an unusable reply | Tries this report again later and continues with the others |
| 409 `result_conflict` or any other 4xx with a `code` | Logs it once and deletes the report file |

The wait starts at 5 seconds, or at 60 seconds after 429, and doubles up to 5 minutes.
It continues after a restart. The worker tries each report at least once. It stops one
day after the deadline of the request, logs that the report was not delivered and
deletes the report file.

A poll sends at most ten reports and starts no further report after 5 seconds. A
report call waits at most 5 seconds for each step of the connection, or for the
timeout of the client when that is shorter. A broker that does not answer thus delays
the next poll by about 5 seconds, and by about 10 seconds when it stops during a round.
The worker command holds its lock on the state directory all the time.

While the key or the input of a request cannot be deleted, the worker keeps the file of
a finished report and marks it as `done`, so that it does not make the report again.

Upgrade the broker first, then the bridge and the worker. See the
[supported versions](upgrading.md#supported-versions-of-the-components). An older worker
ignores `reports/`.

The default SSH adapter requires POSIX nonblocking pipes and retains at most
64 KiB combined stdout/stderr bytes. It reads at most one additional byte to
detect overflow, multiplexes stdin and both output streams, and applies
`ssh_timeout` to I/O and the wait for exit. Timeout, overflow and capture faults
terminate the owned local process group and reap its leader before returning an
unknown outcome. The dispatcher runs `sudo pct` through the same adapter. It
cannot stop a process that runs as root, so after a command timeout, an overflow
or a capture fault the operation can continue, and the outcome is unknown. This is
bounded capture and cleanup, not an overall heap limit or a sandbox against
deliberately escaping subprocesses.

Stored stdout/stderr excerpts are limited to 4096 characters each. The worker
copies only these fields from the dispatcher JSON, and only with the given type:

| Result field | Value |
| --- | --- |
| `dispatcher_lease_id`, `dispatcher_error` | String, at most 4096 characters |
| `dispatcher_replayed` | Boolean |
| `dispatcher_outcome` | Only the value `unknown` |
| `dispatcher_deleted`, `dispatcher_kept`, `dispatcher_failed`, `dispatcher_kept_over_limit` | Snapshot names of a prune: at most 256 strings, each at most 4096 characters |
| `dispatcher_deleted_omitted`, `dispatcher_kept_omitted`, `dispatcher_failed_omitted`, `dispatcher_kept_over_limit_omitted` | Number of names that are missing from that list |
| `dispatcher_report_truncated` | Only `true`: at least one list is not complete |

They are excerpts, not new authorization evidence. Custom
`ssh_runner` implementations retain the existing callable shape but own the
same bounds and ambiguity contract; after starting SSH they must report
ambiguous aborts with `subprocess.TimeoutExpired` or the worker's
`SshCaptureError`, never retry internally.

Results use the same private atomic publication as pending inputs and become
visible before the worker removes the input and key. Readers
therefore see a pending request or complete terminal JSON during publication,
not a partially written result. A failed result write leaves input and keys
intact and removes its temporary file; it does not publish partial JSON.
The target dispatcher and its claim store are included. Policy-bounded snapshot
pruning is included with the dispatcher. A generic outcome API does not exist yet.

#### Leftover keys and temporary files

`run` and the worker command delete these files after the first poll and then once
per day. There is no setting. `process_pending_once` does not do it.

| File | Deleted when |
| --- | --- |
| `keys/{key_id}.key` | It is at least one day old and no file in `input/` names it |
| `.{request_id}.json.*.tmp` in `input/`, `results/` and `reports/` | It is at least one day old |

- The age is the time since the last change of the file. A file with a time in the
  future stays.
- The bridge normally writes the input within 30 seconds after the key. The limit of one
  day thus protects the key of a request that the bridge creates at the same time.
- When a file in `input/` cannot be read, is not a JSON object or names no valid key,
  the worker deletes nothing in this round and logs a warning. It tries again after one day
  or after a restart. This also applies to a foreign file in `input/`.
- Files with other names, symbolic links, certificates and results stay. When one of the
  four directories is a symbolic link, the worker deletes nothing.
- When a file cannot be deleted, the worker logs a warning and continues.

### Bridge command

`privilege-broker-bridge` answers one call and ends. It lets a program use the
bridge without the broker credential, the ephemeral keys or the state directory.
It reads one JSON frame from stdin, at most 64 KiB in 10 seconds:

```json
{"version": 1, "id": "0123456789abcdef0123456789abcdef", "operation": "request", "arguments": {"action": "ct.start", "ct_id": 7001, "reason": "Start after maintenance"}}
```

`id` is a new random value of 32 lowercase hex digits. The operation `status`
has the one argument `request_id`. The optional member `mcp_server_version` has the
[version of the MCP server](#versions-of-the-components); a bad value is `unknown` and
refuses nothing. The command refuses every other member,
duplicate names and trailing data before it reads a credential or contacts the
broker. The reply is one line with the same `version` and `id`, and an `outcome`:

| `outcome` | Other member | Meaning |
| --- | --- | --- |
| `ok` | `result` | The return value of `request_mutation` or `read_status` |
| `refused` | `message` | Certain: this call created no request |
| `failed` | none | `status` only: the state cannot be read; the caller can ask again |
| `unknown` | none | `request` only: the broker can have the request; do not repeat the call |

A create call without a valid reply is also `unknown`, for example after a
timeout or a lost connection. The diagnostics of `unknown` and `failed` go only to
stderr; do not give them to an agent. A `refused` reply has its reason in
`message`.

The exit status is `0` with a reply and `1` without one. There is no reply when
the frame has no valid `id` or cannot be read: invalid JSON or UTF-8, duplicate
names, trailing data, too much input, a timeout, or a device as stdin.

| Environment variable | Requirement |
| --- | --- |
| `PVE_BROKER_URL`, `PVE_BROKER_MTLS_CERT_PATH`, `PVE_BROKER_MTLS_KEY_PATH`, `PVE_BROKER_TLS_CA_PATH`, `PVE_BROKER_STATE_DIR` | The same values as for the [worker command](#worker-command) |
| `PVE_BROKER_PUBLIC_URL` | Required `https://` base URL of the approval pages |
| `PVE_BRIDGE_REQUESTER` | Required requester name, 1-100 characters |

The command must use the worker's account. Start it from that account, or let
another account start only the root-owned
[wrapper](../examples/bridge/privilege-broker-bridge), which holds the
configuration and ignores everything except stdin:

- On the same host, the [sudo rule](../examples/bridge/sudoers) permits this
  wrapper without arguments. The caller runs
  `sudo -n -u privilege-broker-agent /usr/local/libexec/privilege-broker-bridge`.
- From another host, the [authorized key](../examples/bridge/authorized_keys)
  permits only the wrapper, from one address, without a terminal or forwarding.
  Use a separate SSH key, `ssh -T`, `BatchMode=yes`, `StrictHostKeyChecking=yes`
  and a pinned known-hosts file. The worker account needs a login shell such as
  `/bin/sh`, because `sshd` starts a forced command through it. It also needs the
  password value `*` (`usermod --password '*'`): it permits no password login,
  but `sshd` without PAM refuses an account that is locked with `!`.

All callers of one wrapper share its broker identity, requester name and request
limit, and each caller can read the result of a request whose ID it knows.

The bridge and the worker share two files, both readable only by their owner.
`keys/{key_id}.key` is an unencrypted Ed25519 private key in OpenSSH format, and
`key_id` has 32 hex digits. `input/{request_id}.json` is one object with
`request_id`, `action`, `ct_id`, `reason`, `public_key`, `key_id` and
`expires_at`. The key exists before the input file appears.

### MCP server

`privilege-broker-mcp` is a Go program in `mcp-server/`. It gives an MCP client
the tools `pve_mutation_request` and `pve_mutation_status` over stdio, and in
`PVE_MCP_MODE=direct` also `pve_mutation_list` (wrapping `GET /v1/broker/requests`
with distinct approval `status` and `execution_state`). It has no
network listener. In default `command` mode it reads no credential: for each call
it starts the configured command once, sends one frame through stdin and reads one
reply. In `PVE_MCP_MODE=direct` it reads explicit mTLS client certificate, private
key and CA bundle files and calls the broker over HTTPS directly (no proxy, no
redirects, no automatic retry on create).
[The release process](releases.md) describes the files with the program.
Its only argument is `--version`, which prints the version and ends; it needs no setting.

| Environment variable | Requirement |
| --- | --- |
| `PVE_MCP_MODE` | Optional: `command` (default when unset) or `direct` |
| `PVE_MCP_COMMAND` | Required in `command` mode (forbidden in `direct` mode): JSON list of strings that starts `privilege-broker-bridge`, directly or through `sudo` or `ssh`, for example `["/usr/local/lib/privilege-broker/bin/privilege-broker-bridge"]`. The first item is an absolute path. No shell reads the list |
| `PVE_BROKER_PUBLIC_URL` | Required `https://` base URL of the approval pages, the same value as for the bridge command. The server refuses a reply with another approval URL |
| `PVE_BROKER_URL` | Required in `direct` mode: `https://` base URL of the broker's mTLS API endpoint |
| `PVE_BROKER_CLIENT_CERT` | Required in `direct` mode: absolute path to the PEM client certificate |
| `PVE_BROKER_CLIENT_KEY` | Required in `direct` mode: absolute path to the PEM client private key |
| `PVE_BROKER_CA_CERT` | Required in `direct` mode: absolute path to the PEM CA bundle for verifying the broker certificate |
| `PVE_MCP_REQUESTER` | Required in `direct` mode: requester name (1-100 characters) sent on create calls |

The list selects one of three placements; the server itself does not change:

| Placement | `PVE_MCP_COMMAND` | The agent account can |
| --- | --- | --- |
| Separate account, recommended | `["/usr/bin/sudo", "-n", "-u", "privilege-broker-agent", "/usr/local/libexec/privilege-broker-bridge"]` | Only request and read status |
| Other host | `["/usr/bin/ssh", "-T", "-F", "/etc/privilege-broker/bridge-ssh.conf", "bridge"]` | Only request and read status |
| Same account | `["/usr/local/lib/privilege-broker/bin/privilege-broker-bridge"]` | Also read the broker credential and the ephemeral keys |

The [bridge command](#bridge-command) describes the wrapper, the sudo rule and
the authorized key for the first two placements. In the example, the alias
`bridge` and the SSH options are in the file that `-F` names.

The command gets the environment of the server and the working directory `/`.
The server runs one command at a time and stops it after 30 seconds or 1 MiB of
output. It cannot stop a process of another account, for example after `sudo`.
Then the call returns after about 34 seconds. The next call waits at most 30
seconds for that process, and then reports that another call still runs.

A create call gives the version of the server to the bridge command. A command of release
0.12.0 or earlier refuses this before it contacts the broker. The server then starts it
once more without the version, and does not send the version again until it restarts.

A create call without a valid reply is reported as unknown, and the server never
repeats it. Only the bridge can repeat a call to the broker, as described for the
[bridge](#agent-bridge-and-worker).
The agent must not repeat it before the operator checks the pending requests. The
stderr of the command goes only to the stderr of the server, at most 4 KiB for
each call. Control and invisible characters in replies are shown as code points,
for example `⟦U+200B⟧`; line feeds and tabs in `stdout` and `stderr` stay.

A failed call is an error result. Its text is for people, and its structured content has
the member `outcome` for programs:

| `outcome` | `pve_mutation_request` | `pve_mutation_status` |
| --- | --- | --- |
| `refused` | The bridge command or the broker refused the call, and no request was created | The bridge command refused the call |
| `not_sent` | The call was not sent, and no request was created | The call was not sent |
| `uncertain` | The request may exist. Do not repeat the call | The state was not read. Ask again later |

The MCP library refuses arguments of a wrong type or value itself. That error has no
`outcome`, and nothing was sent.

An accepted tool call in the MCP client is not an approval. Only the passkey
decision at the broker approves a request.

The [agent skill](../skills/pve-approval/SKILL.md) tells an agent how to request,
wait and verify. Copy its directory to the skill directory of the agent.

### Worker command

`privilege-broker-worker` runs the worker from environment variables. Its options
are `--check` and `--help`. It exits with status 2 and names every missing or
invalid variable when the configuration is incomplete. It exits with status 1 and
names the variable when it cannot use a certificate, key, CA or known-hosts file
or the state directory. The sample unit then starts it again.

| Environment variable | Requirement |
| --- | --- |
| `PVE_BROKER_URL` | Required `https://` URL of the TLS frontend |
| `PVE_BROKER_MTLS_CERT_PATH`, `PVE_BROKER_MTLS_KEY_PATH` | Required absolute paths of the mTLS client certificate and key |
| `PVE_BROKER_TLS_CA_PATH` | Optional absolute path of the CA bundle that signed the broker certificate; unset uses the system trust store |
| `PVE_BROKER_STATE_DIR` | Required absolute path, shared with the bridge |
| `PVE_WORKER_SSH_TARGETS` | Required comma-separated `user@host` list, tried in order; each entry can [name a port](#ssh-port-of-a-target) |
| `PVE_WORKER_SSH_PORT` | Required SSH port of each target that names none |
| `PVE_WORKER_KNOWN_HOSTS` | Required absolute path of the pinned host keys |
| `PVE_WORKER_POLL_INTERVAL`, `PVE_WORKER_SSH_TIMEOUT` | Optional positive seconds; defaults `5` and `240` |
| `PVE_WORKER_EXPIRY_GRACE` | Optional seconds, at least `60`, because a pickup can end 60 seconds after the decision deadline; default `60` |

The command holds a lock on `worker.lock` in the state directory. A second
worker command for the same directory exits with status 2. The lock does not
cover library callers or a network filesystem.

`privilege-broker-worker --check` tests a start without doing it. Run it as the
account of the worker, with its environment. It reads the same variables, opens
the same files and exits with the same status, or prints one line and exits with
status 0. It creates and writes nothing, takes no lock, takes no request and
contacts nobody, so the running worker can continue. A missing state directory
or lock file passes when the account can create it. It does not test that the
broker or a node answers.

The [sample unit](../examples/worker/privilege-broker-worker.service) and
[environment file](../examples/worker/worker.env) run the worker as a
dedicated account. The bridge must use the same account, because request inputs
and ephemeral keys are readable only by their owner.

#### SSH port of a target

A target can end with its own SSH port, from 1 to 65535. An IPv6 address then needs
brackets. A target cannot start with `-` or hold a space or a control character.

| Target | Port |
| --- | --- |
| `ops@node-a.example.test` | `PVE_WORKER_SSH_PORT` |
| `ops@node-a.example.test:2222` | 2222 |
| `ops@192.0.2.10:2222` | 2222 |
| `ops@[2001:db8::10]:2222` | 2222 |
| `ops@[2001:db8::10]` or `ops@2001:db8::10` | `PVE_WORKER_SSH_PORT` |

An IPv6 address without brackets never names a port. The worker command does not start
with a bad entry, but it does not check the host and port of an `ssh://` target. There,
the port has no effect, because the worker gives `ssh` the option `-p` with
`PVE_WORKER_SSH_PORT`. Logs and results name a target as you wrote it.

In the known-hosts file, write the key of a node on a port other than 22 under
`[host]:port`, for example `[2001:db8::10]:2222`. For port 22, write the host alone, an
IPv6 address without brackets. If the file has no key under `[host]:port`, OpenSSH also
accepts a matching key under the host alone.

#### A node that is offline

With two or more targets, the worker opens a TCP connection to the SSH port of a
target and closes it before it starts `ssh`. It sends nothing on this connection.

- **No address of the target accepts the connection in 5 seconds.** The worker logs a
  warning and skips this target. It never starts `ssh` for it in this request.
- **The connection works.** The worker starts `ssh`. If `ssh` then fails, for example
  with exit status 255, the operation may have run. The result is `unknown`, and the
  worker tries no other target.
- **The test cannot decide.** The worker starts `ssh` without a test. This is so when
  the name of the target does not resolve, when the target is an `ssh://` address, and
  from 30 seconds after the worker received the certificate. The last limit leaves time
  to use the certificate, which is valid for 120 seconds.

The connection tests can add up to 35 seconds to one operation (30 seconds to start them
and 5 seconds for the last one), plus the time to resolve the names, so include them in
the stop time limit of the service (`TimeoutStopSec`).

If a target was skipped and no other target has the container, the local result is
`error`, and its text names the skipped targets. No operation ran. The report is
`uncertain` with `WORKER_ERROR` and not `TARGET_NOT_FOUND`, because a skipped node can
have the container. Start the node, then make a new request.

The worker does no test with one target, or when a library caller supplies its own
`ssh_runner`, which can use another route to the node. The worker uses `ssh -F /dev/null`.
Thus a host alias, `ProxyJump` or `ProxyCommand` from an SSH configuration file has no
effect, and the test uses the same direct route as `ssh`.

The worker writes the certificate file just before the first SSH connection, or before
the [connection tests](#a-node-that-is-offline) when it does them. After a stop with
that file present, the next start ends the request as `unknown` and never repeats the
operation. This is also so after a stop during the tests, although SSH did not start.
After an earlier stop, no operation ran. The next
start continues with the request, or ends it as `error` if the broker already
issued the certificate.

On SIGTERM, for example from `systemctl stop` or `systemctl restart`, the command
starts no further request and exits with status 0. An operation in progress ends
first, and its real result is stored. A stop can thus take as long as
`PVE_WORKER_SSH_TIMEOUT` plus the broker calls around it. The command then sends at
most one more report; the others go after the next start. An idle worker exits within
one second. A broker call in progress ends first, also the call that only shows that the
worker runs. Ctrl-C does not wait: it ends the
command with status 130.

The unit must have `KillMode=mixed`, or systemd also ends `ssh` and the result stays
`unknown`. `TimeoutStopSec` must be longer than the SSH timeout and the broker calls,
or systemd kills the worker too early. To update an installation, copy both lines from
the sample unit to your unit, run `systemctl daemon-reload`, and only then restart.
A new worker with an old unit does not finish an operation correctly.

## Read lane

`privilege-broker-pve-read` gives verified requesters typed, read-only metadata from the
PVE API. No approval is necessary. It is a separate process with its own listener, PVE
token and audit file, and it cannot sign, approve or execute. The base package is enough.
Run it with its own account, not the one of the broker.

The tests use a synthetic PVE API. **A read from a real PVE API has not been tested.** Not
there yet: the diagnostic reads (tier R1, such as `ct.logs`), a sample unit, and an MCP
server for reads ([#399](https://github.com/mikomiel/privilege-broker/issues/399)).

| Environment variable | Requirement |
| --- | --- |
| `PVE_READ_CLIENTS_JSON` | Required JSON object that maps each identity to its IP address or a list of them, in the form of `PVE_BROKER_MTLS_CLIENTS_JSON` |
| `PVE_READ_POLICY_FILE` | Required absolute path of the [target policy](#target-policy). Version 2 is permitted, but it has no denied targets |
| `PVE_READ_PVE_HOST`, `PVE_READ_PVE_PORT` | Required host name or IP address of the PVE API, which its certificate must contain, and the port; default `8006`. The time limit does not cover name resolution, so use an address or a hosts entry |
| `PVE_READ_PVE_CA_FILE` | Required absolute path of the PEM file with the only authorities that the command trusts |
| `PVE_READ_PVE_TOKEN_FILE` | Required absolute path of the file with one line `USER@REALM!TOKENID=SECRET`. It must be a [private file](#private-secret-files). Give the token only `PVEAuditor` or less |
| `PVE_READ_AUDIT_FILE` | Required absolute path of the [audit file](#audit-file-of-the-reads). Its directory must exist |
| `PVE_READ_LISTEN_ADDRESS`, `PVE_READ_LISTEN_PORT` | Optional; defaults `127.0.0.1` and `8942`. The only other address is `::1` |
| `PVE_READ_MONITORING_TOKEN_FILE` | Optional private file with the bearer token for `GET /metrics`, with the rules of `PVE_BROKER_MONITORING_TOKEN_FILE` |

The command reads its settings and the policy only at start. It does not start if another
variable with a name that starts with `PVE_` or `UNIFI_` is present, also an empty one. So
the lease key, the CA key or the database of the broker cannot be in the same environment.
It exits with status 2 for a wrong setting, and with status 1 for a file or an address that
it cannot use.

`privilege-broker-pve-read --check` tests the settings and the files, and then sends one
request for the list of guests to PVE. It shows no part of the reply, changes nothing,
writes no audit record and does not listen. It shows that the address, the certificate and
the token are correct. It does not show that the token has all privileges for the reads.

### Route of the reads

The [frontend trust boundary](#frontend-trust-boundary) applies here too: a TLS frontend on
the same host sets the same two identity headers. The sample frontends do not forward this
route. For nginx, add this to the server block for the agents, which sets the headers:

```nginx
location = /v1/pve/reads {
    proxy_pass http://127.0.0.1:8942;
}
```

`POST /v1/pve/reads` is the only route for reads. Its JSON body has exactly three members
and at most 1024 bytes:

```json
{"action": "guest.status", "target_kind": "ct", "target_id": 7001}
```

| `action` | `target_kind` | `target_id` |
| --- | --- | --- |
| `node.status`, `guest.list`, `storage.list`, `backup.list`, `task.list` | `node` | Name of the node |
| `guest.status`, `guest.config`, `guest.snapshots` | `ct` or `vm` | Guest ID as a number |

It is one POST and not a GET path for each action, so that the name of a target is in no
access log of the frontend, and so that one closed schema can also describe later reads.

Each of these reads has tier R0: it needs no grant in the policy, only a target that is not denied.
`guest.config`, `guest.snapshots` and `task.list` show only a part of what PVE sends:

- `guest.config` gives the values in force, without changes that wait for a restart: `arch`,
  `cores`, `cpulimit`, `cpuunits`, `lock`, `memory`, `onboot`, `ostype`, `protection`, `tags`
  and `template`; for a container also `hostname`, `swap` and `unprivileged`; for a VM also
  `balloon`, `bios`, `name`, `numa`, `sockets` and `vcpus`. It gives no other key, so no
  description, volume, network, hook script, raw `lxc` key or cloud-init value. A key that is
  not set in PVE is absent.
- `guest.snapshots` gives `name`, `snaptime` and `parent`, but no description.
- `task.list` gives the latest 100 tasks from the last 500 that PVE returns: `type`, `starttime`,
  `endtime`, `vmid` and `status`, which is `running`, `ok`, `warnings`, `failed` or `unknown`.
  It gives no error text, which can contain a command or an address. It also gives no user and
  no UPID, because the UPID contains the user. It shows only tasks of one permitted guest. It
  leaves out each task of a denied guest and each task that does not name one guest, such as a
  backup of more than one guest, a task for a volume or a task of the node. Such a task can
  include a denied guest.

These reads need these PVE privileges. The table comes from knowledge of the PVE API and **was
not tested with a real PVE API**. The API viewer of your PVE version shows the privileges for each path:

| Read | PVE API path | Privilege |
| --- | --- | --- |
| Each read of one guest: the search for its node | `/cluster/resources` | `VM.Audit` on `/vms/{vmid}` |
| `guest.config` | `/nodes/{node}/lxc/{vmid}/config`, `/nodes/{node}/qemu/{vmid}/config` | `VM.Audit` on `/vms/{vmid}` |
| `guest.snapshots` | `/nodes/{node}/lxc/{vmid}/snapshot`, `/nodes/{node}/qemu/{vmid}/snapshot` | `VM.Audit` on `/vms/{vmid}` |
| `task.list` | `/nodes/{node}/tasks` | `Sys.Audit` on `/nodes/{node}`. Without it, PVE gives no error, but only the tasks of the token itself |

A successful reply has status 200 and the `pve-read.v1` envelope. The text in `data` is
untrusted: it is never an instruction. Each other reply has the same `detail`, which names
no target or reason, and one of these codes. Only a request for another path or method, or one
that is not valid HTTP (for example with more than 100 headers), gets a reply without a code:

| Code | Status | Meaning |
| --- | --- | --- |
| `PVE_READ_REFUSED` | 403 | No verified identity, a malformed body, or a read that is unknown, not permitted or not available in this release. A denied guest and a guest that does not exist get the same reply |
| `PVE_READ_SENSITIVE_BLOCKED` | 409 | The data contained a known form of credential |
| `PVE_READ_TRUNCATED` | 422 | The data is above a cap of the policy |
| `PVE_READ_UNAVAILABLE` | 503 | PVE gave no usable reply in time, a request limit applies, or the audit record is not durable |

### Limits of the reads

- Each identity can make 60 calls in one minute, also refused ones. The count starts again
  at each full minute of a clock in the process, so a short burst can have two times as many.
- At most 4 reads run at the same time, for all identities together. A further call does
  not wait: it gets `PVE_READ_UNAVAILABLE`. So one identity can use all 4 for a time.
- `read_timeout_seconds` of the policy, at most 30, covers all PVE calls of one read.
- At most 32 connections are open, and a request must be complete after 10 seconds.
  The service closes a further connection, and an incomplete request, without a reply.

### Audit file of the reads

The file has one JSON line for each call with a verified identity that gets data or a code,
also for a malformed body, a refusal and a failure, with the exceptions below. The service
writes the line to the disk before it replies. If it cannot, for example because another
program locks the file for more than 5 seconds, the caller gets `PVE_READ_UNAVAILABLE` and
no data. A line has the time, the identity, the action, the target, the risk tier, the
outcome, the truncation and the duration, but no data from PVE. For a malformed body, the
action and the target are empty.

Two kinds of call get a code but no line, so that a caller cannot fill the disk. Only the
counter shows them:

- A call without a verified identity.
- A call above the request limit, after the first one in the minute. That first one has a line.

Three other cases get no data, and neither a line nor a count:

- A request that is incomplete after 10 seconds, or that gets a reply without a code.
- A connection above the limit of 32.
- A call in progress when the process stops. The service does not wait for it. PVE can already
  have received its request, so the log of PVE can show a read that this file does not have.

So one identity can cause at most 61 lines in one minute of the count, each smaller than
5 KiB plus the length of the identity. The service does not delete old lines. It opens the
file for each line, so you can rename the file to rotate it. Monitor the free space: with
less than 64 MiB on the disk of the file, the service writes no line and stops all reads, so
that the file cannot use the last space of another program, such as the broker.

### Health and metrics of the reads

`GET /health` replies with status 200 while the process can reply. It does not contact PVE.

`GET /metrics` needs the monitoring token. Without the setting or the correct token, the
reply is the one for an unknown path. It has one counter, `privilege_broker_pve_read_requests_total`,
which starts at zero with each start. The label `action` is a known action or `other`. The
label `outcome` is `ok`, `refused`, `unavailable`, `truncated`, `sensitive_blocked`,
`limited` for a call above the request limit, or `unverified` for a call without a verified identity.

## Target dispatcher

The target-side dispatcher runs on the PVE node and is reached only through the
restricted SSH certificate. It takes every path explicitly; there is no built-in
deployment path and no environment read:

```python
from pathlib import Path
from privilege_broker.pve.dispatcher import DispatchConfig, dispatch, parse_request

config = DispatchConfig(
    policy_path=Path("/etc/example-dispatcher/policy.json"),  # same policy grants as the broker, version 2 or 3
    lease_public_key_path=Path("/etc/ssh/example-lease.pub"),  # Ed25519 lease signer key
    claim_db_path=Path("/var/lib/example-dispatcher/claims.sqlite3"),  # deployer-protected
    lxc_conf_dir=Path("/etc/pve/lxc"),  # lists only this node's containers
    command_timeout=180,  # keep the worker ssh_timeout above this
)
request = parse_request(stdin_document)
exit_code, output = dispatch(request, config, public_key=key, now=int(time.time()))
```

[Install the dispatcher on a PVE node](node-installation.md) has sample SSH, sudo
and forced-command files.

The command `privilege-broker-dispatcher` (also
`python -m privilege_broker.pve.dispatcher`) requires `--policy`,
`--lease-public-key`, `--claim-db` and `--lxc-conf-dir`; `--sudo-path` and
`--pct-path` override the fixed helper paths and `--command-timeout` overrides
the operation budget. It reads one request
from stdin. That read is bounded to 64 KiB and 10 seconds, so a caller cannot
stream input, withhold EOF or grow the process before authorization runs. A terminal or another
character device as stdin is refused before the first read. It prints one JSON document and exits with the operation's exit code,
`1` for a refusal or `3` for `not_on_this_node`.

With `--check` it tests the policy, the lease key, the container directory and the
claim database, and reads no request. Run it as the account of the dispatcher. It
prints one line and exits with status `0`, or `1` for a problem. It tests the schema
in a copy in memory, so it changes no claim and other dispatchers can continue.
SQLite can leave a `-wal` and a `-shm` file beside the database, as in a start. A
missing database passes when the account can create it. The check does not test the
sudo rules or `pct`.

The dispatcher enforces, in order: request shape, lease structure, audience,
profile, `max_dispatches == 1`, signature, the current target policy, the lease
TTL, the execution digest rebuilt from the actual action and container, action
and target scope, and container locality. Only then does it claim the lease and
run one fixed argv through `sudo pct` with `shell=False`. No caller input reaches
the command line except the validated positive container ID and, for a snapshot,
a name derived from the lease UUID.

The claim store is a SQLite WAL database with its parent at mode `0700` and the
file at `0600` where the filesystem permits. That mode is applied when the
dispatcher creates the directory: an existing parent keeps whatever mode it
already has, and the deployer must verify it. It is created by the dispatcher
identity; never open it with `sudo` or as root. A terminal claim is replayed from
storage, a claim left `CLAIMED` by a dead process becomes `UNKNOWN`, and a stored
claim whose action or target differs from the presented request is refused as
`UNKNOWN`. Truncated output is stored at 4096 bytes per stream. Claims are never
deleted: a row has at most 8 KiB of output, and a snapshot prune adds a report of at
most 64 KiB.

At-most-once dispatch is bound to one host: run exactly one eligible executor
per target for the lease lifetime, and never place the SQLite database on a
network filesystem. A target that can move to another dispatcher inside that
lifetime is out of scope until broker-side executor binding exists.

`ct.snapshot_prune` is the one action with no fixed argv: it lists the
container's snapshots and deletes only broker-owned `broker-*` snapshots older
than the policy's `snapshot_retention_days`. Retention never comes from the
request, unrelated snapshots are never candidates, and every `pct` call shares
one `command_timeout` budget. The report carries `deleted`, `kept`, `failed` and
`kept_over_limit`; a failed delete makes the exit code non-zero, and a delete
that times out may still complete, so it is reported as an unknown outcome. The
approval page states the retention the policy will apply.

## Pull executor command

`privilege-broker-pve-executor` runs the API-only pull executor against the
broker's [PVE executor routes](#pve-executor-routes) and the local PVE HTTPS API.
The base package is enough (no `server` extra). It reads all settings from the
environment, opens no listening port and uses no SSH.

| Environment variable | Requirement |
| --- | --- |
| `PVE_EXECUTOR_BROKER_URL` | Required `https://` URL of the broker without path, query, fragment or userinfo; port must be non-zero (defaults to `443`) |
| `PVE_EXECUTOR_ID` | Required executor and PVE node name: 1-253 `[A-Za-z0-9.-]` characters, starting with an ASCII letter or digit |
| `PVE_EXECUTOR_CAPABILITIES` | Optional comma-separated capability names; default `ct.lifecycle`. Supported values: `ct.lifecycle` and opt-in `ct.snapshot` |
| `PVE_EXECUTOR_BROKER_CA_FILE`, `PVE_EXECUTOR_BROKER_CERT_FILE`, `PVE_EXECUTOR_BROKER_KEY_FILE` | Required absolute paths of the pinned broker CA and mTLS client certificate and key |
| `PVE_EXECUTOR_LEASE_PUBLIC_KEY_FILE` | Required absolute path of the Ed25519 lease-verification public key |
| `PVE_EXECUTOR_POLICY_FILE` | Required absolute path of the [target policy](#target-policy) (version 2 or 3) |
| `PVE_EXECUTOR_STATE_DB` | Required absolute path of the local execution SQLite database (see rules below) |
| `PVE_EXECUTOR_PVE_URL` | Required explicit loopback URL: `https://127.0.0.1:<port>/api2/json` or `https://[::1]:<port>/api2/json` with a numeric non-zero port, no query, fragment or userinfo |
| `PVE_EXECUTOR_PVE_CA_FILE` | Required absolute path of the PEM file with the only authorities trusted for the local PVE API |
| `PVE_EXECUTOR_PVE_TOKEN_FILE` | Required absolute path of the PVE API token file (`USER@REALM!TOKENID=SECRET`); must satisfy the descriptor-checked [private file](#private-secret-files) rules |
| `PVE_EXECUTOR_POLL_INTERVAL`, `PVE_EXECUTOR_BROKER_TIMEOUT`, `PVE_EXECUTOR_PVE_TIMEOUT` | Required positive finite number of seconds |

State database checks require an existing parent directory to be owned by the
executor account with no group or other access (mode `0700`) and writable and
searchable by it; an absent parent must be creatable. When present, the database
and any `-wal` or `-shm` sidecar must be regular non-symlink files owned by the
executor account with no group or other access (mode `0600`) and readable and
writable by it. An existing database is inspected in an in-memory copy
(for an existing WAL-mode database or `-wal` sidecar,
`DurableStore.copy_in_memory()` writes a private temporary copy before loading
it into memory, without modifying the original) and must
expose the expected `executions` columns with `request_id` as a single-column
`PRIMARY KEY` or non-partial single-column `UNIQUE` index.

`PVE_EXECUTOR_PVE_TOKEN_FILE` is opened with `O_NONBLOCK | O_NOCTTY` (symlinks
followed) and checked on the open file descriptor: regular file up to 4096 bytes,
single-line ASCII text, owner-owned `0400`/`0600`, root-owned `0400`, or
root-owned `0440` with the exact systemd `LoadCredential` POSIX ACL.

The command accepts:

- `--version`: print the package version and exit `0`.
- `--check`: mutually exclusive with `--once`. Run offline, side-effect-free
  validation of all settings, policy, broker trust material, lease public key,
  PVE CA, PVE token file permissions and read-only state database schema. It sends
  no network request and creates or modifies nothing in the original state
  database (see the `DurableStore.copy_in_memory()` note above for WAL copies),
  then prints one line and exits `0`.
- `--once`: validate configuration, run one recovery and poll cycle, and exit
  `0` (or `1` if the broker poll fails).
- No mode flag: validate configuration and run the sequential daemon loop until
  `SIGTERM` (handled through a non-blocking pipe). When `NOTIFY_SOCKET` starts
  with `/` or `@`, it sends systemd `sd_notify` datagrams: `READY=1`,
  `WATCHDOG=1` after each cycle, and `STOPPING=1` on exit.

It exits with status `2` for missing or invalid environment settings (all
problems reported together without echoing values), `1` for an unusable file,
token, state database or failed `--once` poll, and `130` on `KeyboardInterrupt`.

## Certificate source restriction

The library and service require an explicit source restriction:

```python
from privilege_broker.pve.authorization import CertificateCommandBuilder, CertificatePolicy

policy = CertificatePolicy(source="198.51.100.88/32")
builder = CertificateCommandBuilder(policy)
```

The address is documentation data, not a deployable default. Empty,
unrestricted or invalid networks fail. The principal, forced dispatcher,
short validity and disabled forwarding remain fixed in the PVE adapter.
The builder only returns argv; the configured service signer invokes local
`ssh-keygen` with that argv and a timeout. It does not connect to PVE.

A certificate is safe only with the trusted typed dispatcher and lease
verification on the target. The extracted dispatcher performs that verification
and enforces the same policy before it claims the lease; snapshot pruning is
enforced by the extracted dispatcher. Do not treat certificate issuance as an operation
outcome, and never enable a general shell as a substitute for the dispatcher.

## Operator notifications

The destination comes only from `PVE_BROKER_NOTIFY_WEBHOOK_FILE`, never a
request. The URL is a credential, so only its file path belongs in configuration.

Without the setting, or with an empty value, delivery is off, and the service
writes one log line about it at start. When the setting has a value, the service
does not start if the file is missing, unreadable or empty, or if it does not
contain a usable URL. A usable URL starts with `https://` and has a host.
`http://` is accepted only for a loopback address (`localhost`, `127.0.0.0/8` or
`::1`). The URL must have no user information, spaces, control characters or
invalid port. The error names the setting and the problem, but not the path or the
content. The service reads the file only at start and sends no test message, so it
does not find a well-formed URL of the wrong destination. Operators must verify
delivery separately.

The service follows no redirect. A redirect is a failed delivery, so configure the
final URL.

An `https://` URL uses the proxy settings of the environment. An `http://` URL never
goes through such a proxy.

Older versions started without notifications when the file was missing,
unreadable or empty. Before an upgrade, make sure that the account of the service
can read the file and that the file is not empty, or remove the setting.

For Discord, the sender escapes agent-controlled text, disables mentions and link embeds,
uses English labels and explicit UTC expiry, and applies a transport timeout.
Audit records distinguish successful delivery from failure without storing
the webhook URL or raw provider error. A successful delivery records the backend name. Neither outcome approves the request.

FastAPI owns after-response delivery tasks. For a request, this is not a durable
notification queue: a crash can lose delivery, and an HTTP response is not evidence
that a message reached an operator. Approval, notification and execution remain
separate states. No Discord or PVE request is made by the test suite.

### ntfy

```sh
PVE_BROKER_NOTIFY_BACKEND=ntfy
PVE_BROKER_NOTIFY_WEBHOOK_FILE=/run/secrets/notify-url     # contains https://ntfy.example.test/your-topic
PVE_BROKER_NOTIFY_TOKEN_FILE=/run/secrets/notify-token     # optional
```

The name of a public ntfy topic works like a password: everybody who knows it can
read the messages and send their own. Use a long random name, or a server with
access control. The reason text of each request, with the targets and names in the
message, goes to the ntfy service.

The service publishes plain text of at most 4096 bytes with the fixed title
`privilege-broker`, and sends the token as `Authorization: Bearer`. In text that the
broker did not create, it shows `.` inside a word as `[.]`, `://` as `[:]//`, `@`
as `[@]` and `<!` and `<#` as `<[!]` and `<[#]`, so that no client turns it into a link or a mention.
The limit of each part of a message applies to the text with these replacements. The token must be printable ASCII
without spaces. The service does not start with a token file that it cannot use, or
with a token file and the `discord` backend.

### Apprise

[Apprise API](https://github.com/caronc/apprise-api) is a server that you run. It
sends one message to the services of a saved configuration.

```sh
PVE_BROKER_NOTIFY_BACKEND=apprise
PVE_BROKER_NOTIFY_WEBHOOK_FILE=/run/secrets/notify-url     # contains https://apprise.example.test/notify/broker?tag=approvals
PVE_BROKER_NOTIFY_TOKEN_FILE=/run/secrets/notify-token     # contains broker-notify:synthetic-password
```

On the Apprise API server, make one saved configuration for the broker, with a login
of its own. Do not give the broker the login of the administrator. In the example, the
key of the configuration is `broker`.

The token file contains the login as `user:password`, in printable ASCII without
spaces. The user part has no colon, the password can have colons. The file is optional,
for a server without authentication or a public configuration. The service sends the
login only as `Authorization: Basic`. It does not start with a file that it cannot use,
or with a token file and the `discord` backend. Use `https://`, because the login and
the message go to that server.

The service sends one JSON object with the title `privilege-broker`, the message as
`body`, the `type` `info` and the `format` `text`. It sends no destination and no tag.
Give each service in the configuration a tag and add `?tag=NAME` to the URL. Apprise API
refuses a notification without a tag with status 400, also with `?tag=all`, when the
configuration is locked (for example with `APPRISE_CONFIG_LOCK=yes`) and the login is not
that of the administrator. Without a lock, a URL without a tag reaches only the services
that have no tag.

The message has the [plain form of ntfy](#ntfy). With an approval address of at most 160 characters, it has
at most 1024 characters, which some services need.

A service that reads Markdown in plain text, for example Discord or Mattermost, can
format the reason and the names. For Discord, use the `discord` backend.

The reason text of each request, with the targets and names in the message, goes to the
Apprise API server and to its services.

A delivery is successful only if the server accepts it:

- Apprise API also answers with status 424 when only one of several services failed. The
  audit log then names a failed delivery although a message arrived. The service tries a
  [notice of an identity change](#notices-of-identity-changes) again, so such a notice can
  arrive more than once.
- Apprise API waits for its services, and the service waits at most 5 seconds for the
  answer. A slow service thus gives a failed delivery, although the message can arrive.

### Notices of identity changes

The service sends one notice to the same destination for each change of the admins,
their passkeys or their sessions: the bootstrap enrollment, each change of the
[Security page](#security-page-security) and each change of
[`privilege-broker-admin`](database.md#show-the-admins-revoke-a-passkey-and-end-sessions).
If you do not expect a notice, treat it as an attack: check the admins and passkeys with
`privilege-broker-admin list`, and see [Recover an admin](database.md#recover-an-admin).

A notice contains the kind of the change, the actor, the target, the time and the
origin of the broker. The actor `host` is the command on the broker host. For a passkey,
the notice also names its admin. It shows an ended session only by the first characters
of its ID. It contains no link to a page, code or secret.

The notice never delays or undoes the change. The database stores its state:

| State | Meaning |
| --- | --- |
| `pending` | The notice is not sent yet |
| `sent` | The destination accepted the notice. This does not show that a person read it |
| `failed` | The last of 7 attempts started, and none was successful. The service does not try again |
| `disabled` | Delivery was off when the service handled the change. The notice is never sent, also if you turn delivery on later. A change of the host command waits as `pending` until the service runs |

The service makes the first attempt directly after its own change. The
[maintenance](#maintenance) makes the first attempt for a change of the host command, usually
within about one minute, or after the next start if the service is stopped. The first
pause after a failed attempt is 2 minutes, and each pause is twice as long as the one before.
The last attempt is thus about 2 hours after the first one. If the service stops during
an attempt, the operators can get the same notice twice.

Each failed attempt writes a warning to the log, with the number of the change and the
class of the error. The audit log and the metrics contain only the notifications for
requests. To see the changes without a notice, run this command as the service account:

```sh
sqlite3 "file:$PVE_BROKER_DATABASE?mode=ro" \
  "SELECT sequence, datetime(created_at, 'unixepoch'), kind, notice FROM broker_identity_events WHERE notice != 'sent'"
```

## Container image

The [release workflow](releases.md) publishes
`ghcr.io/mikomiel/privilege-broker` for `linux/amd64` and `linux/arm64`.
Publication happens only from a `v*` release tag, the one release-please creates
from a human-merged release PR; a feature merge never publishes. The image tag
is the version without `v`, and `latest` moves only to the highest release of
`main`. Pull requests build each platform on its own runner. They import the
service module as a non-root user, sign a certificate on a read-only root
filesystem, and start the image with its own entrypoint and synthetic
configuration until `/health` answers. A scheduled scan of the image of `main`
reports high-severity vulnerabilities that have a fix.

To get an image, replace `X.Y.Z` with a version from
[GitHub Releases](https://github.com/mikomiel/privilege-broker/releases):

```sh
docker pull ghcr.io/mikomiel/privilege-broker:X.Y.Z
```

[Releases](releases.md) shows how to verify that this repository built it.

Pin the digest, never a tag: `latest` moves, and a digest identifies the exact
bytes an estate runs. A published version tag is never rebuilt. `sha-*` tags
are no longer published; existing ones stay. The build emits an SBOM and a
provenance attestation. Before the release tags the image, it verifies the
attestation and that both platforms pull anonymously. It records the digest in
the job summary and in the notes of the GitHub Release. The image also carries `org.opencontainers.image.source`,
`.version` and `.revision` labels.

Released digests are kept. The
[registry rules](releases.md#registry-retention-and-deprecation) say how a
broken release is deprecated and when an image may be deleted.

The image runs the approval service as a non-root user. It installs the project
from the repository source and its runtime dependencies from `uv.lock`. It reads its configuration from the same
environment variables as a direct install, so the service definition and the
policy are unchanged. It binds `127.0.0.1:8940`, which is why the container is
expected to run with host networking behind the host's TLS-terminating proxy;
publishing the port instead would bypass the frontend trust boundary.

To use another port, set `UVICORN_PORT` in the environment of the container, from 1
to 65535. It moves the service, the health check of the image and
[`privilege-broker-state ready`](database.md#check-that-the-service-is-ready)
together. The host stays `127.0.0.1`. The TLS frontend must then use the same port:
in the [nginx example](../examples/frontend/nginx.conf), change each `proxy_pass`
line. Releases 0.10.0 and earlier ignore the setting and listen on port 8940.

Give the container a writable state directory for the approval database and
mount key material read-only. Certificate signing writes a temporary public
key and its certificate through `TMPDIR`, so a read-only root filesystem needs
a writable `/tmp` (for example `--tmpfs /tmp`) in addition to the state
directory. The image installs `openssh-client` because the service runs
`ssh-keygen` itself; no shell is required.

The entrypoint passes `--no-proxy-headers`. The service authenticates the
frontend by its peer address, which must be loopback, so uvicorn must not
rewrite the client from forwarded headers.

The dispatcher and the worker stay host-side executables. They need `pct`,
`sudo` and the SSH user CA, and the wire contract assumes the dispatcher runs
on the Proxmox host; putting them in this container would move the trust
boundary rather than package it.
