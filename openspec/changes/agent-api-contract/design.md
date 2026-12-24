## Context

These facts were checked in the source at `c0507897`:

- Most refusals have only `detail`. A reply of the request limiter has `error` instead, and the 422 reply also has `fields`.
- On the PVE agent routes, `_http_error` turns the refusal for too many pending requests into 429 and each other `ValueError` into 409. An unknown request, a policy refusal and an expired request thus have the same status. UniFi replies 404 to an unknown request and 403 to a policy refusal.
- The PVE create reply has no `approval_url`. The bridge builds the link from its own setting. The UniFi create and status replies have no `expires_at`.
- The bridge makes a new SSH key for each call and does not compare the returned `ssh_fingerprint`.
- The PVE digest contains a random nonce, so it cannot show that two create calls have the same input. The UniFi digest covers only the proposal.
- The PVE `execution_state` is always `not_executed`. The worker writes its result to a file, then deletes the keys and the input. An older worker processes each file in `input/`.
- The worker calls an exit status of 0 `succeeded`, also without a valid dispatcher reply. It calls a refusal by the dispatcher `failed`, although nothing ran.
- The UniFi result route accepts the same result again. It refuses a different one with 409 and does not store it.

## Decisions

### 1. One format for refusals

Each refusal that the application makes has this body:

```json
{"detail": "request has expired", "code": "request_expired"}
```

- The HTTP status and the text do not change. The text can change later; the code cannot.
- 422 keeps `fields`. The limiter keeps `error` and gets `detail` and `code`.
- A code has the pattern `^[a-z][a-z0-9_]{0,63}$`. All codes are in one list in the source and in the documentation. A test compares them.
- One reason has one code on every route, also when the providers use different statuses.
- A code gives no more information than the status and text of today. Each failure of a passkey check has the same code.
- A client treats an unknown or missing code by the HTTP status.
- An unhandled error (500) and a refusal by the TLS frontend are not part of the contract.

The first list:

| Code | Reason |
| --- | --- |
| `invalid_request` | The body, a header or a query value is not valid |
| `body_too_large` | The body or the proposal is too large |
| `connection_closed` | The client closed the connection before the end of the body |
| `route_not_found`, `method_not_allowed` | No such path or method |
| `rate_limited` | The request limit of the route is reached |
| `pending_limit_reached` | The identity has too many pending requests |
| `access_denied` | The identity, source, origin or operator proxy is not accepted |
| `authentication_required` | A session or the enrollment secret is missing or wrong |
| `policy_refused` | The policy does not permit the operation |
| `request_not_found` | No such request for this caller |
| `request_expired` | The deadline of the request, lease or approval passed |
| `request_state_conflict` | The present state does not permit this step |
| `certificate_already_fetched` | The single certificate was issued before |
| `key_mismatch` | The SSH key is not the key of the request |
| `digest_mismatch` | The digest is not the digest of the request |
| `capability_missing` | The executor does not declare the necessary capability |
| `no_passkey` | No passkey is registered |
| `passkey_refused` | The passkey ceremony failed |
| `idempotency_conflict` | The key belongs to a request with different input |
| `result_conflict` | A different result was reported before |

The provider methods raise a subclass of `ValueError` that carries the code. A library caller that catches `ValueError` still works.

### 2. Approval link and poll interval

- The PVE create reply gets `approval_url`, from the same origin as the notification. The bridge continues to use its own setting, because the MCP server compares the link with that setting.
- The UniFi create and status replies get `expires_at`, with the meaning that it has for PVE.
- The create and status replies of both providers get `poll_after_seconds`:

| State | Value |
| --- | --- |
| `pending`, or approved and waiting for pickup | 5 |
| `executing`, or `awaiting_report` when a report is expected | 15 |
| Every other state, also `awaiting_report` without an expected report | `null` |

The two `awaiting_report` values need the statement of decision 6, so they come with the result route. The value is advice. The route limits do not change. A client without the field uses its own interval.

### 3. Idempotent creation

`POST /v1/broker/requests` and `POST /v1/unifi/requests` accept an optional `Idempotency-Key` header with one UUID. A second header or another format gets 422.

- The key belongs to one provider and one mTLS identity.
- With the same input, the reply contains the first request with its present status. The HTTP status is 200 instead of 201.
- With different input, the reply is 409 `idempotency_conflict`. The source address is part of the input, because only the original source can use the request.
- PVE compares the stored action, target, reason, requester, hostname, SSH key and source. UniFi compares the proposal digest and the source. No extra digest is stored. A client must thus send the same SSH key again.
- The broker looks for the key after the validation of the body, but before the policy check and the pending limit. A repeated call then succeeds also with ten pending requests. With a key, a call that has an invalid value and is also outside the policy thus gets the refusal for the invalid value.
- The lookup and the insert are in one write transaction. A partial unique index on identity and key protects two processes.
- A replay creates no row, sends no notification, extends no deadline and gives no authority. It can only store that the deadline is over, with the one audit event for this, as a status call does. It counts against the route limit.
- A key lives as long as its request. The UniFi retention can be as short as 3600 seconds. The contract is thus: do not repeat a key more than one hour after the first call.

A client without the header gets the behaviour of today.

### 4. Bridge

- The bridge compares `ssh_fingerprint` in the create reply with its own key. If it is different or missing, the bridge tries to cancel the request and returns an error without the link. It writes no input file.
- The bridge sends a new key with each create call. If the reply is lost, it repeats the call once with the same key and the same SSH key. It does not repeat after a clear refusal, such as 429.
- If the second call is refused, the outcome is `unknown` and not `refused`, because the first call can have created a request.
- Both calls together stay within the time that the MCP server gives the command.
- An older broker ignores the header. The repeated call can then create a second request, and the bridge continues with that one. The first request has no input file, so the worker never uses it, and it expires. The upgrade order avoids this.

### 5. The PVE result is a claim

The worker sends `POST /v1/broker/requests/{request_id}/result` with a state and a code:

```json
{"state": "succeeded", "code": "OPERATION_SUCCEEDED"}
```

- `state` is `succeeded`, `failed`, `refused` or `uncertain`. `code` has the pattern of the UniFi result. The route accepts no output, node name or other text.
- Only the original identity and source can send it, and only after the certificate was fetched. The bridge and the worker use the same identity, so this does not prove who sent it. The status reply therefore has `verified: false` in `execution_report`, and the page says `reported by the worker, not verified`.
- The broker never uses a result to give, renew, repeat or refuse authority.
- The broker accepts a late report as long as the request exists.
- The same report again gets 200 and changes nothing. A different report changes the state to `uncertain` with the code `CONFLICTING_REPORTS`. The broker commits this with an audit event before it replies 409 `result_conflict`. Each later report also gets 409 and changes nothing. A worker cannot send this reserved code.
- The new audit events are `execution_reported` and `execution_report_conflict`. The second one contains both reports.

The status reply gets `execution_report`: `null`, or an object with `code`, `reported_at` and `verified: false`. `execution_state` follows this table:

| Certificate | Report | `execution_state` |
| --- | --- | --- |
| Not fetched | - | `not_executed` |
| Fetched | None | `awaiting_report` |
| Fetched | One | The reported state |
| Fetched | Two different ones | `uncertain` |

`executing` stays in the vocabulary, but PVE does not use it, because the broker does not see the start.

### 6. The worker says that it will report

An older worker never reports. The broker cannot distinguish this from a lost report. A new worker thus sends the header `Execution-Report: expected` with its certificate request, and the broker stores it with the fetched certificate. A missing or other value means that no report is expected. The header has no effect on the certificate.

Without it, the state is `awaiting_report`, the page says that this worker does not report, and `poll_after_seconds` is `null`. [Issue #156](https://github.com/mikomiel/privilege-broker/issues/156) uses the value to decide which missing report is an unknown outcome.

### 7. What the worker reports

The report comes only from the stored local result. No unclear result becomes `succeeded`, `failed` or `refused`.

| Local result | State | Code |
| --- | --- | --- |
| Exit status 0 with a valid dispatcher reply for this lease | `succeeded` | `OPERATION_SUCCEEDED` |
| Other exit status with a valid dispatcher reply for this lease | `failed` | `OPERATION_FAILED` |
| Valid refusal by the dispatcher, not marked as unknown | `refused` | `DISPATCHER_REFUSED` |
| Each configured node said that it does not have the container | `refused` | `TARGET_NOT_FOUND` |
| Dispatcher marked the outcome as unknown | `uncertain` | `DISPATCHER_UNKNOWN` |
| Timeout, lost connection or no valid dispatcher reply | `uncertain` | `NO_VALID_REPLY` |
| Worker stopped during the dispatch | `uncertain` | `WORKER_STOPPED` |
| Any other error or a local expiry | `uncertain` | `WORKER_ERROR` |
| Request denied or cancelled | No report | - |

`failed` means that the command ran and returned an error. It does not mean that nothing changed. The local result file keeps its present values, with one exception: when the report of a dispatch to a node is `uncertain`, the local status is `unknown`, for each exit status. The local status `failed` stays only for `OPERATION_FAILED` and `DISPATCHER_REFUSED`. The file and the broker then agree on what is unclear ([issue #181](https://github.com/mikomiel/privilege-broker/issues/181)). The bridge and the MCP server know this value and do not change.

### 8. Delivery of the report

- The worker writes the local result, then `reports/{request_id}.json`, then deletes the keys and the input. After a stop between these steps, it makes a missing report from the stored result. It does not write an existing report again, because that file has the progress of the delivery.
- `reports/` is a new directory. An older worker does not read it and cannot mistake a report for a request.
- The worker sends reports after the pending requests of each poll, at most ten for each poll. The wait between tries grows to five minutes. The timeout of a call is 5 seconds, and no call starts later than 5 seconds after the first one.
- It tries at least once and stops 86400 seconds after `expires_at` of the input. This is always before the minimum retention of 172800 seconds ends.
- It deletes the report after 200 and after a final refusal, which is a 4xx with a code, except 403, 404 `route_not_found` and 429. It tries again after a network error, 429 or 5xx. A 404 `route_not_found` comes from an older broker, a 4xx without a code does not come from the broker, and a 403 means that the broker got no identity. It thus also tries again after each of them. Another identity gets 409, which is final.
- While the input of the request cannot be deleted, a finished report stays and is marked as `done`. The worker then does not make or send it again.
- When the broker cannot take any report (a network error, 429, 502, 503, 504, an older broker, a 403 or a 4xx without a code), only one report is tried again, and all others wait for it. After any other 5xx, with or without a code, only that report waits. After 429 the wait starts at 60 seconds, because the broker counts its limit for each minute.
- A failed report changes neither the local result nor the operation. The worker never repeats an operation because of it.

### 9. Schema steps

Each step belongs to the pull request that uses it. The maintainer of the core modules gives the number when that pull request is ready to merge.

| Step | Table | Columns |
| --- | --- | --- |
| PVE idempotency | `broker_requests` | `idempotency_key`, with a partial unique index with `mtls_identity` |
| UniFi idempotency | `unifi_broker_requests` | `idempotency_key`, with a partial unique index with `requester` |
| PVE result | `broker_requests` | `result_state`, `result_code`, `reported_at`, `report_expected` |

All columns are nullable, and no step changes a present row. `awaiting_report` is calculated and not stored. A request from before the upgrade whose certificate was fetched thus shows `awaiting_report` without an expected report.

### 10. Boundary with issue #156

This change owns the result route, its columns and the key. Issue #156 owns the retention, the metrics and the unknown outcomes: a stored `uncertain`, or a missing report that was expected, 86400 seconds after `expires_at` of the request. An approval can only move that deadline later, so the worker stops before the case opens. The PVE retention comes after the PVE result.

## Order and compatibility

| Pair | Behaviour |
| --- | --- |
| Old client, new broker | It ignores new members. A client that refuses unknown `execution_state` values must be updated first. |
| New bridge, old broker | No code and no idempotency; see decision 4. |
| New worker, old broker | The broker ignores the header. The worker keeps the report until its limit and then logs that it was not delivered. |
| Old worker, new broker | The operation works as before. The state stays `awaiting_report`. |

## Risks

- **A wrong claim looks like proof.** The name, the page text and `verified: false` say what it is. The page does not use the colour of success for it.
- **An agent repeats a failed operation.** Each new operation still needs a new approval. The documentation tells the agent to check the target first.
- **A code gives information to an attacker.** The table maps only reasons that the text shows today.
- **Two processes with one key.** The write transaction and the unique index protect the request; a test uses two stores.

## Rollback

Refusal codes, the link and the poll interval need no schema step. A return to the release before them is a normal downgrade.

Release 0.7.0 and earlier ignore the schema number and start on the upgraded database, so the return needs no backup. They ignore the `Idempotency-Key`, and they keep the stored reports but do not show them. A later release that knows fewer schema steps does not start on the upgraded database. The return then needs the backup from before the upgrade. `docs/database.md` describes both cases. Stop the worker first and keep its state directory. An older worker leaves `reports/` alone, and a later upgrade sends the reports that are still in time.

## Alternatives

- **RFC 9457 problem documents.** They replace `detail` with another format and media type, which breaks present clients.
- **New HTTP statuses for PVE.** Cleaner, but a client that uses 409 today would break. The code gives the same information.
- **A digest of the create input.** It needs another column, although the row already has each value.
- **The dispatcher reports the result.** The node would need broker access and credentials.
- **A result signed by the worker.** The worker is on the requester side, so a signature does not make the result independent.
- **The report in the input file.** An older worker would process it as a request.

## Decided points

| No. | Point | Decision |
| --- | --- | --- |
| 1 | HTTP status of a replay | 200. A client can see that no new request exists. 201 would hide it. |
| 2 | PVE idempotency for a call that the MCP client repeats | Not in this change. The bridge would have to store the SSH key for each request key. The repeat inside the bridge covers a lost broker reply. |
| 3 | A different UniFi result | It keeps 409 without a stored conflict. The UniFi executor has its own identity, and this change does not touch its contract. |
| 4 | `expires_at` for UniFi, which the issue does not name | It is added with the poll interval. A client needs it to know when to stop. |
