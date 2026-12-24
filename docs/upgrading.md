# Upgrade from 0.7.0 to 0.8.0

This page is for a person who runs release 0.7.0. Follow the steps first, then
read the [changes that need an action](#changes-that-need-an-action).

## Before the upgrade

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

## Upgrade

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

## After the upgrade

1. `GET /health` replies `{"status":"ok"}`. This shows only that the process runs.
2. If you set the [monitoring token](configuration.md#readiness), `GET /ready` on the
   loopback port replies with status 200. Without the token, it replies 404.
3. Open the console at `/`. The passkeys and the operator sessions stay valid.
4. Make one request for a harmless operation on a test container, and approve it.
   The status for the agent must have `execution_state` `succeeded`. Then check the
   container, because this state is a claim of the worker.

## Changes that need an action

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

## New and optional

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

## Return to 0.7.0

Stop the bridge and the worker first. Then follow
[Return to an earlier release](database.md#return-to-an-earlier-release). Release
0.7.0 starts with the upgraded database, so you do not need the backup. After the
return:

- `execution_state` is always `not_executed` again, and the reports are not visible.
- A repeated create call makes a second request.
- `/ready`, `/metrics` and the commands for the worker and the bridge do not exist.
- The service starts without notifications when the webhook file is not usable.
