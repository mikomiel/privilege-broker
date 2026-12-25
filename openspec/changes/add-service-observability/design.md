## Context

The service is one process with one SQLite connection and one lock (`core/store.py`). These facts were checked in the source at `c0507897`, and the behaviour of SQLite 3.53.1, OpenSSH and FastAPI was measured with synthetic data:

- `/health` returns a constant.
- The PVE provider stores an expiry only in `get_broker_request`, when somebody reads the request. The UniFi provider calculates it in `_state` and never stores it.
- The UniFi provider deletes old requests at start, on creation and when its executor asks for work. The default is 30 days. PVE requests and audit rows are never deleted.
- `append_event` is the only function that writes to `broker_audit_events`. The source has 23 event names.
- The IDs of audit rows have no gaps: SQLite gives an ID back when a transaction rolls back. A missing ID thus means a deleted row.
- `CaCertificateSigner.sign` runs `ssh-keygen` for at most 30 seconds while it holds the store lock and the write transaction.
- A commit that changes one row succeeds on a full database, because it needs no new page.
- A usual route for `/ready` is easy to find without the token: the reply has rate limit headers, `POST` gets 405, `/ready/` gets a redirect, and `/openapi.json` lists the path.

## Decisions

### 1. Access to the two paths

An ASGI layer around the application answers `GET /ready` and `GET /metrics` when the bearer token is correct. In every other case it passes the call on. The router has no such route, so the reply is the reply for an unknown path, not a copy of it.

- `PVE_BROKER_MONITORING_TOKEN_FILE` names the file. Without the setting, the layer is not installed.
- If the setting is present but the file is missing, not readable or has fewer than 32 characters, the service does not start. Monitoring that is silently off is worse than a failed start.
- The broker reads the file once at start and compares the token in constant time. A new token needs a restart.
- The token gives access only to these two paths. No other token or identity gives access to them.
- The TLS frontend must refuse both paths on its browser and mTLS listeners. The monitoring system reaches the loopback port on the broker host, or a separate listener that the deployer adds. The guide shows both.

### 2. Readiness

`/ready` replies 200, or 503 when a check fails. The body has the result and one fixed code for each check. It contains no path, no error text and no key material.

| Check | Passes when | Codes of a failure |
| --- | --- | --- |
| `database` | One row in a small table changes and the commit succeeds on the connection that the decisions use | `busy`, `read_only`, `full`, `error` |
| `storage` | The file system of the database has at least 16 MiB free; this limit is fixed | `low`, `error` |
| `certificate_authority` | `ssh-keygen -y` can load the key, or the PVE policy grants no operation | `missing`, `unusable` |
| `temporary_directory` | A private file can be written and removed in the directory that signing uses, or the PVE policy grants no operation | `unusable` |

- The storage check exists because the commit alone does not find a full disk.
- `ssh-keygen -y` signs nothing, and Python still does not read the key. In a test with eight keys (valid, encrypted, with too open permissions, truncated, empty, missing, a public key, and without its `.pub` file), it gave the same result as real signing.
- The check waits at most 2 seconds for the store lock, 1 second for another SQLite writer and 3 seconds for `ssh-keygen`. The reply thus comes in less than 10 seconds, the usual limit of a scrape.
- Only one check runs at a time. A result stays valid for 5 seconds, so many calls cannot cause many commits or processes.
- `/ready` says nothing about lease signing, because the service does not start without that key. It does not test notifications.
- It is not a restart signal. A restart does not repair a full disk or a missing key, and it ends each open request to the service. The container health check does not change.

### 3. Metrics

The output is the Prometheus text format. All values are counters or gauges, and all labels come from fixed lists, so a small writer in the source is enough and no library is necessary.

| Metric | Labels | Source |
| --- | --- | --- |
| `privilege_broker_ready` | `check` | The result of decision 2 |
| `privilege_broker_database_free_bytes` | none | The storage check |
| `privilege_broker_audit_events_total` | `event` | A table with one total for each event name |
| `privilege_broker_http_replies_total` | `route`, `method`, `status` | Memory; starts at zero with the process |
| `privilege_broker_maintenance_last_success_timestamp_seconds` | none | Memory, from decision 5 |
| `privilege_broker_maintenance_failures_total` | none | Memory, from decision 5 |

- `append_event` adds one to the total in the transaction that writes the row. Two calls of today, the results of a notification, have no transaction and get one. The schema step fills the totals from the present rows. Retention does not change a total.
- The list of event names is in `core/audit.py`. A test compares it with each call of `append_event`. A name that exists only in the database, from another release, counts as `other`. Each name is always present, also with the value 0, so that the first event is visible as an increase.
- `route` is the route template, such as `/v1/broker/requests/{request_id}`. A call that matches no route counts as `unmatched`, and an unknown method as `other`. The counter is the outermost layer, so it also counts a refusal by the limiter, a body that is too large and an unhandled error.
- If the database does not answer, `/metrics` still replies with the readiness and HTTP values and leaves out the event totals.

No label or value contains a request ID, reason, target, identity or address.

### 4. Sample alerts

The rules are a file in `examples/monitoring/`. A test checks that each metric and each label value in it exists. The guide has a first response for each one.

| Alert | Condition | First response |
| --- | --- | --- |
| Broker does not answer | The scrape fails for 5 minutes | Check the service and its log. |
| Broker is not ready | A check is 0 for 5 minutes | Read the code in `/ready`. Do not restart as the first step. |
| Notification failed | New `notification_failed` | Open the console, and check the webhook file and egress. |
| Approval not picked up | New event of decision 5 | Check that the worker or the executor runs. |
| Server errors | HTTP replies with status 5xx | Read the service log. |
| Many refused passkey attempts | More than 10 refusals in 15 minutes | Check the origin and the clock. Without a cause, treat it as an attack. |
| Maintenance does not run | No success for 15 minutes | Check `/ready` and the service log. |
| Unknown outcome | New event of decision 8 | Check the target before a new request, then mark the case as checked. |

### 5. One maintenance task

The task starts and stops with the application. It runs each 60 seconds, in a worker thread, in transactions of at most 100 rows. It releases the lock between them. At shutdown, the store closes only after the present transaction.

- It stores `expired` for each provider with the same rule as today: PVE when the deadline is before now, UniFi when the deadline is now or earlier. The update repeats the condition, so a read and the task cannot both write an event.
- A pending request gets `request_expired` or `unifi_request_expired`. An approval that was not picked up gets `approval_not_picked_up` or `unifi_approval_not_picked_up`.
- Each decision still checks its own deadline. If the task does not run, no authority lasts longer.
- The schema step of this slice stores the expiry of requests that ended before the upgrade, and writes one audit event with their number. Without this, the first run would send an alert for each old approval.
- The UniFi retention moves into the task. Its setting, default and rules do not change.
- A failed run writes the error class to the log, raises the failure counter and does not stop the service. The next run tries again.

### 6. Retention

| Setting | Without it | Minimum |
| --- | --- | --- |
| `PVE_BROKER_REQUEST_RETENTION_SECONDS` | PVE requests stay | 172800 (2 days) |
| `PVE_BROKER_AUDIT_RETENTION_SECONDS` | Audit rows stay | 7776000 (90 days), open decision 1 |

- An upgrade deletes nothing that the earlier release kept.
- PVE retention deletes a request that was denied, cancelled or expired, or whose certificate was fetched. It counts from the last deadline. It never deletes a request with an open unknown outcome, or one whose announced report can still arrive. The minimum keeps a request for a late worker report and for an idempotency key. This slice therefore comes after the PVE result of issue #155.
- Audit retention deletes a row when it is older than the limit, its request no longer exists in either provider, and it is not an identity event. Rows that belong to no request, such as a refused sign-in, follow the same limit.
- Identity events are never deleted. They are the events that change who can approve: today `passkey_enrolled`, `passkey_adopted`, `passkey_revoked`, `admin_removed`, `admin_recovered` and `enrollment_bootstrap_completed`, and later each new event of `admin-passkey-management` that adds or removes an admin or a passkey. A new name and an ended session do not change who can approve. A refused attempt is not an identity event, because a caller without a session can cause it, and the log would then grow without a limit.
- The task reads the audit log by ID in batches and remembers its position in memory. It needs no new index.
- A row is deleted only when the next row of the log is also older than the limit. The newest row has no next row, so it is never deleted. When the export runs more often than the limit, the next row is in a file before its predecessor can be deleted. The last row of the newest file thus stays, and the export can compare it with the database. To keep only the newest row is not enough: the event of a deletion makes another row the newest one before the next export.
- Each batch that deletes rows writes one event with their number and the first and last ID.
- Retention does not wait for an export. The guide says that an export must be complete before the limit is set, and that it must then run more often than the limit. Without that, rows can be deleted that are in no file, and the export can refuse to continue.

### 7. Export and verification

`privilege-broker-audit` runs on the broker host, as the service account, while the service runs or is stopped. It opens the database read-only, does not create it, and refuses a schema number that it does not know.

`export --database FILE --directory DIR`:

- One directory belongs to one history of one database. The command takes a lock on the directory, finds the last complete file and continues after its last row. The first run starts at ID 1, so it records and reports the rows that were deleted before it.
- A run writes new JSON Lines files with mode `0600`. Each file has at most 10,000 rows from one short read, so a usual run writes one file, and no read stays open while a file is written. A file contains: a header with the format, the ID range and the missing IDs, one line for each audit row, and a last line with the number of rows and a SHA-256 of the lines before. It syncs the file and then renames it. A run that stops early leaves no incomplete file with a final name, and the next run continues after the last complete file. Without new rows, it writes no file.
- The directory must exist, belong to the account that runs the command and have mode `0700`. The command does not create it.
- If rows are missing, because retention deleted them before this export, the command exports the other rows, writes the missing ID ranges into the header and returns status 3. The next run continues after this file, so it reports them once. The command reads the highest ID that was ever used before it reads the rows. If the last exported ID is smaller at the end, the newest rows were deleted. The command then prints their range and returns status 3, but writes no file without rows. It does this again until a new row comes, and the header of that file records the range.
- Before it writes, the command compares the last file with the database. A different row among those that still exist, no row that still exists, or a last ID above the highest ID that the database ever used, means that the database was replaced, for example by a backup. The command then writes nothing and returns status 1. The restore guide tells the deployer to keep the old directory as evidence and to start a new one.

`verify --database FILE --directory DIR` compares a copy with a database, or with a backup of it. It returns status 3 and lists the row IDs for each of these:

- a file that is damaged, incomplete or missing from the sequence. The first file starts at ID 1. The command cannot see that the newest file is missing, so it prints the ID range of the files
- a database that ends before the files, for example an older backup
- newest rows that are missing in the database, because retention never deletes the newest row
- no row of the files in the database, because nothing then shows that both have the same history
- a row that differs
- an identity event that is missing in the database
- another row that is missing in the database although it is younger than the minimum audit retention. This is a constant of 90 days, and the audit retention uses the same constant.

It also always prints the missing IDs that a header records, but does not return status 3 for them alone. Status 3 stays for a difference between the files and the database. An export that stops after it wrote such a file does not return status 3, and the next run does not report the gap again.

Status 0 means complete, 1 means that the command could not do its work, and 3 means that it found something.

**Limit.** A person who can write the database and the export directory can change both, and can calculate each checksum again. The evidence is the copy on a host that the broker host cannot change. A hash chain in the same database would not change this. The files contain names of operators, identities, digests and key fingerprints, so they need the same protection as the database.

### 8. Unknown outcomes

- For UniFi, a claim that has no result after its grant ended, or a reported result `uncertain`, is an unknown outcome. The task or the result route writes `unifi_execution_uncertain` once for each request. The schema step marks the cases that exist at the upgrade without an event for each one.
- For PVE, a stored result `uncertain`, which includes two different reports, is an unknown outcome. The result route writes `pve_execution_uncertain` in the transaction that stores the result, once for each request. The schema step marks the cases that exist at the upgrade without an event for each one.
- For PVE, a missing report is an unknown outcome only when the worker announced a report. With issue #155, a new worker announces it when it fetches the certificate, and the broker stores this with the request. The case opens 90000 seconds after the last deadline of the request, `expires_at`. The worker stops its regular attempts 86400 seconds after the first deadline, and the other hour is for a clock difference. The task then writes the same event.
- A request without the announcement is not a case. An older worker never reports, so each of its operations would send an alert, and its rows would stay for ever. The announcement is a statement of the requester side, like the result, and gives no authority.
- A late result does not close a case. Only the operator does.
- The console shows open cases. A signed-in operator can mark one as checked. The broker stores who and when, and writes an audit event.
- "Checked" gives no authority, starts nothing and does not change the reported result. A late result is still stored. The UniFi retention, which today keeps a claim without a result for ever, can then delete a checked case.
- The alert fires on a new event and not on the number of open cases, so an old case does not hide a new one.

## Order

1. `/ready` with the access rule.
2. Event names, totals and `/metrics`.
3. Sample alerts for the metrics of step 2.
4. The maintenance task, stored expiry and the two alerts for it.
5. `privilege-broker-audit export`, then `verify`.
6. Audit retention, which needs steps 4 and 5.
7. Unknown outcomes for UniFi, then for PVE after issue #155.
8. PVE request retention, after step 7.

Each schema step contains only what its slice uses. An index comes with the query that needs it. Steps 1 to 3 ship in one release, and step 4 ships in the next one.

## Risks

- **The readiness check writes.** One small commit for each scrape. The 5-second result and the single check limit it.
- **A long certificate signature blocks the check.** It then reports `busy`. The alert waits 5 minutes, and signing takes at most 30 seconds.
- **The path is visible through the frontend.** The token still protects it, and the reply does not show that it exists.
- **The task holds the lock.** Batches of 100 rows and a release between them keep decisions fast. A test measures the longest wait with many old rows.
- **Deleted evidence.** Retention is off by default, the minimum is long, and the export records each gap.

## Rollback

`/ready` and `/metrics` turn off when the setting is removed. Retention stops when its setting is removed; deleted rows come back only from a backup or an export. A release with fewer schema steps does not start on the upgraded database, as `docs/database.md` describes. Slices that ship in one release need only one backup.

Release 0.7.0 and earlier ignore the schema number and start. They do not add to the event totals and do not store the UniFi expiry. After the next upgrade, the totals are thus too low, and the first maintenance run can send alerts for approvals that ended in the meantime.

## Alternatives

- **A separate monitoring port.** Better isolation, but a second listener, and the frontend must be correct in both cases.
- **`prometheus_client`.** It adds a dependency and process values that nobody asked for. The broker needs only counters and gauges.
- **Readiness in `/health`.** It would change a reply that deployers use now, possibly as a restart signal.
- **Metrics from a count of the audit rows.** The value would fall after retention, and each scrape would read the whole table.
- **Retention that waits for the export.** A broken export would then fill the disk of an approval service.

## Open decisions

The operator makes these decisions. None of them blocks a task before 4.2.

| No. | Decision | Recommendation |
| --- | --- | --- |
| 1 | Minimum audit retention, which is also the period in which `verify` reports each missing row | 90 days. It is longer than the 30 days that UniFi requests stay by default, and leaves time to repair an export. |
| 2 | Which events are never deleted | Only events that change who can approve. Refused attempts follow the retention limit. |
| 3 | What "checked" needs | A signed-in session and a valid `Origin`, as it gives no authority. A passkey for each case adds work without protection. |
