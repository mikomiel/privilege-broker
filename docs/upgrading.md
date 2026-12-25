# Upgrade

This page is for a person who runs release 0.7.0 or 0.8.0. These releases make
the backup with [`sqlite3`](database.md#upgrade). If the release that you run has
`privilege-broker-state`, which releases 0.9.0 and earlier do not have, you can
make the backup before an upgrade with its
[`backup` command](database.md#check-for-work-and-make-a-backup).

| Upgrade | Read |
| --- | --- |
| 0.8.0 to 0.9.0 | [From 0.8.0 to 0.9.0](#from-080-to-090) |
| 0.7.0 to 0.9.0 | First [From 0.7.0 to 0.8.0](#from-070-to-080), with the 0.9.0 files. Then the [changes in 0.9.0](#changes-in-090). You do not need to install 0.8.0, because the first start runs all missing database steps. |
| 0.7.0 to 0.8.0 | [From 0.7.0 to 0.8.0](#from-070-to-080) |

## From 0.8.0 to 0.9.0

1. Wait until no request is pending or approved, and the worker has a result for
   each request. This is a precaution.
2. Read the [changes in 0.9.0](#changes-in-090).
3. Stop the bridge and the worker. Then stop the service and make a
   [backup of the database](database.md#upgrade). **Without this backup, you cannot
   return to 0.8.0.**
4. Start the new service with the same settings. The first start changes the
   database schema from step 7 to step 8.
5. Start the bridge and the worker. Their code, the code of the dispatcher and the
   MCP server did not change, so each mix of 0.8.0 and 0.9.0 works. You can upgrade
   them later.
6. Do the [checks after the upgrade](#after-the-upgrade).

### Changes in 0.9.0

| Change | Action |
| --- | --- |
| The first start [ends all operator sessions](database.md#upgrade). | Sign in to the console again. |
| Each passkey belongs to an [admin](configuration.md#enrollment-and-approval). The first start creates one admin for each operator name that has a passkey. | None. The present passkeys sign in and approve as before. |
| Release 0.8.0 does not start with the upgraded database. | Keep the backup until you are sure that you do not [return](#return-to-080). |
| The service deletes [old UniFi requests](configuration.md#unifi-firewall-approvals) in a [maintenance task](configuration.md#maintenance). The first run starts with the service and deletes all requests above the age limit. Earlier releases deleted at most 100 at the start, and then at most 100 in each minute with calls. The age limit did not change, and the audit events stay. | If you want to keep older requests, increase `request_retention_seconds` before the first start. |
| The maintenance task needs the ASGI lifespan. | If you start the service with `--lifespan off`, remove this option. If your own application mounts the broker application, run its [lifespan](configuration.md#approval-service). |

An approval prompt or a sign-in prompt that was opened in 0.8.0 stays valid until its
deadline, at most 5 minutes after it was opened. The check of the
[webhook file](configuration.md#operator-notifications) at the start is not new: 0.8.0
already has it.

New and optional: [`privilege-broker-audit export`](configuration.md#audit-export)
copies the audit log to files, and `GET /metrics` has
[two values for the maintenance task](configuration.md#metrics).

### Return to 0.8.0

Release 0.8.0 reports that it knows only 7 schema steps, does not start and does not
change the database. Stop the bridge and the worker, and
[restore the backup](database.md#restore-a-backup) from before the upgrade. Read there
first what a restored database does not contain. Start 0.8.0 where the steps start the
service.

## From 0.7.0 to 0.8.0

Follow the steps first, then read the
[changes that need an action](#changes-that-need-an-action). All of this section also
applies to an upgrade from 0.7.0 to 0.9.0.

### Before the upgrade

1. Wait until no request is pending or approved, and the worker has a result for
   each request. This is a precaution: a request that waits continues after the
   upgrade if its deadline is not over. But if the worker stops during an operation,
   the result is `unknown`.
2. Check the file in `PVE_BROKER_NOTIFY_WEBHOOK_FILE`. The service account must be
   able to read it, and it must not be empty. If you do not use notifications,
   remove the setting.
3. Make sure that the TLS frontend lets the `Origin` header of the browser through.
4. Make sure that the browser of an operator uses no client certificate of an agent.
5. Change your own clients if they are in the
   [list below](#changes-that-need-an-action).
6. Stop the bridge and the worker. Then stop the service and make a
   [backup of the database](database.md#upgrade).

### Upgrade

Upgrade the parts in this order:

1. The approval service. Use the new image digest, or install the wheel
   [with the `server` extra](configuration.md#approval-service). The first start
   changes the database schema.
2. The bridge and the worker together. They use the same package and need no extra.
3. The dispatcher on [each PVE node](node-installation.md#upgrade-or-go-back-to-an-earlier-version).
   Its input and output did not change, but 0.7.0 can report an operation that it
   could not stop as refused. The new dispatcher reports it as unknown.

If the versions are different for some time:

| Mix | Effect |
| --- | --- |
| New service, 0.7.0 bridge and worker | Requests work. The worker sends no report, so `execution_state` stays `awaiting_report` after the pickup. When the reply to a create call is lost, the 0.7.0 bridge reports an error, but the request stays in the service. The operator can approve it, but no worker runs it, and it expires. |
| 0.7.0 service, new bridge | The service ignores the `Idempotency-Key`. When a reply is lost, the bridge repeats the call, and this can make a second request. The worker runs only the second one. |
| 0.7.0 service, new worker | Operations work. The worker [keeps its reports](configuration.md#agent-bridge-and-worker) and sends them after the upgrade, until one day after the deadline of the request. Until then, `HTTP 404` for a report in the log of the worker is normal. |

### After the upgrade

1. `GET /health` replies `{"status":"ok"}`. This shows only that the process runs.
2. If you set the [monitoring token](configuration.md#readiness), `GET /ready` on the
   loopback port replies with status 200. Without the token, it replies 404.
3. Open the console at `/`. The passkeys stay valid. The operator sessions stay valid
   in 0.8.0, but not in 0.9.0.
4. Make one request for a harmless operation on a test container, and approve it.
   The status for the agent must have `execution_state` `succeeded`. Then check the
   container, because this state is a claim of the worker.

### Changes that need an action

| Change | Action |
| --- | --- |
| The base package does not contain the web server and passkey libraries. | For a direct installation of the service, install the wheel with `[server]` and use the [present start command](configuration.md#approval-service). The image needs no action. |
| The service does not start when the [webhook file](configuration.md#operator-notifications) is missing, unreadable or empty. | Repair the file or remove the setting. |
| PVE approval, PVE denial and the end of an enrollment need the correct [`Origin` header](configuration.md#enrollment-and-approval). Without it, the reply is 403. | Let the header through in the proxy. A script that denies requests must send it. |
| The PVE approval page and its options, status, approval and denial refuse an [agent identity](configuration.md#request-limits) with 403. | An agent reads `GET /v1/broker/requests/{request_id}` and withdraws a request with `POST` to `/cancel` below that path. |
| A request that is not valid gets 422 with [another body](configuration.md#request-bodies): `detail` is text and not a list, and `fields` names the values. | Change clients that read the list in `detail`. |
| A request body above 256 KiB gets 413. | Set the body limit of the proxy to 256 KiB or more. |
| [`execution_state`](architecture.md#implemented-source-boundary) of a PVE request is `awaiting_report` after the pickup, and then the result that the worker reports. In 0.7.0 it was always `not_executed`. An old request with a pickup also shows `awaiting_report`. | Accept the new values `awaiting_report` and `refused`. Do not read `awaiting_report` as a success or a failure. |
| The worker stores `unknown` when the dispatcher gives [no valid reply](configuration.md#agent-bridge-and-worker), also with exit status 0. In 0.7.0, exit status 0 was enough for `succeeded`. | If you use your own dispatcher or `ssh_runner`, return the complete reply. Check the target after `unknown`. |
| A passkey prompt that was open during the upgrade is refused. | Reload the page and click again. |

### New and optional

- [`GET /ready` and `GET /metrics`](configuration.md#readiness) with a token, and
  [sample alerts](configuration.md#alerts). Refuse both paths in the TLS frontend.
- An [`Idempotency-Key`](architecture.md#implemented-source-boundary) for create
  calls. A client can repeat a call with the same key for one hour.
- A [code](configuration.md#refusal-codes) in each refusal, and `approval_url` and
  `poll_after_seconds` in the replies for agents.
- Commands for the [worker](configuration.md#worker-command) and the
  [bridge](configuration.md#bridge-command). Your own program that calls the
  libraries continues to work. Do not run it and the worker command at the same time.
- An [MCP server](configuration.md#mcp-server) in Go, which uses the bridge command.

### Return to 0.7.0

Stop the bridge and the worker first. Then follow
[Return to an earlier release](database.md#return-to-an-earlier-release). Release
0.7.0 starts with the database of 0.8.0 or 0.9.0, so you do not need the backup. After
the return:

- `execution_state` is always `not_executed` again, and the reports are not visible.
- A repeated create call makes a second request.
- `/ready`, `/metrics` and the commands for the worker, the bridge and the audit export
  do not exist.
- The passkeys and the operator sessions stay valid. The next start of 0.9.0 does not
  accept a session that 0.7.0 started.
- The service starts without notifications when the webhook file is not usable.
