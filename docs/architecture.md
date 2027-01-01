# Architecture

The intended flow is authenticated agent → approval broker → operator passkey
→ bounded authorization → trusted executor → observable operation outcome.
Notification delivery is separate and never an authorization decision.

## Implemented source boundary

This list is the module map. The PVE service, the UniFi provider and the operator
console import their shared parts from `privilege_broker.core`.

- `privilege_broker.core`: the parts that do not depend on a provider. `ceremony` controls every approval and sign-in with a passkey: it binds a challenge to one purpose, one subject and one document, and uses it once. The other modules are the SQLite store and the openings of a host command (`store`), its numbered schema steps (`migrations`), active passkeys (`passkeys`), the algorithms of new passkeys (`algorithms`), the check of authenticator data (`authenticator_data`), changes of the admins, each confirmed with a passkey (`admins`), registrations that keep a new passkey as a candidate without authority (`registrations`, used by the bootstrap enrollment, the Security page, the page for a registration link, the recovery on the host and the maintenance task), text with visible hidden characters (`text`), the `Idempotency-Key` of create calls (`idempotency`), the audit log (`audit`), the verified identity of an agent (`identity`), the refusal of redirects for outbound calls (`redirects`), request limits (`limits`) and body rules (`request_body`), refusal codes (`codes`) and their HTTP format (`refusals`), the deadlines of a request, its pickup and its grant (`pickup`), canonical encoding (`canonical`), the signing key (`signing`), the readiness report (`monitoring`), the closed state (`closed`), the metrics (`metrics`) and their counter of HTTP replies (`replies`), the regular work on the database (`maintenance`), the unknown outcomes of both providers (`outcomes`), the command `privilege-broker-audit` (`audit_command`), and the parts of `privilege-broker-state` that read the database or call the service (`state_command`).
- `privilege_broker.pve.common`: versioned target policy and the digest of the execution arguments.
- `privilege_broker.pve.authorization`: immutable requests, signed leases and restricted certificate argv.
- `privilege_broker.pve.service`: the application factory, PVE approval state in SQLite, one-time certificate fetch, and the WebAuthn verifiers, which the factory also gives to the UniFi provider and the operator console.
- `privilege_broker.pve.pull`: the routes with which a PVE executor finds approved work, claims it once for a signed grant, reads its proposal again after the end of the grant, and reports the result. They exist only when the deployment configures executors. No released part creates such a request yet.
- `privilege_broker.pve.grant`: signs and verifies the `pve-grant-v1` grant of a claim. It needs only the base package.
- `privilege_broker.pve.results`: the body of a result report, and the one function that stores the result of an SSH worker or of an executor with its event and its case.
- `privilege_broker.ui`: optional deployer-owned display labels (`labels`), pure semantic diff and history view models (`view_models`), passkey-gated operator console at `/` (`operator`), the Security page and its routes for changes of the admins, off by default (`admin`), the session, cookie, origin check and passkey options that both use (`session`), page rendering with browser security headers (`pages`), and HTML templates that load nothing else (`templates/approval.html`, `templates/index.html`, `templates/security.html`). `pages` puts the style of `templates/console.css` into the Security, enrollment and registration pages.
- `privilege_broker.notifications`: server-owned Discord, ntfy or Apprise API delivery with credential-safe errors and inert agent text.
- `privilege_broker.identity_notices`: one notice for each identity change, with its delivery state and a limited number of attempts in the database.
- `privilege_broker.pve.client`: mTLS broker HTTP client; the endpoint and trust material are explicit constructor input and transient failures classify separately from final refusals.
- `privilege_broker.pve.bridge`: agent-side request creation with an ephemeral Ed25519 key, strict response validation and pending-input publication.
- `privilege_broker.pve.bridge_command`: the `privilege-broker-bridge` command; checks one frame from an untrusted sender, runs one bridge operation and answers with one frame.
- `privilege_broker.pve.worker`: poll-and-dispatch worker that fetches the lease and the one-time certificate, tries the configured nodes in order and writes terminal result files.
- `privilege_broker.pve.worker_command`: the `privilege-broker-worker` command; checks the configured files, holds one lock per state directory and runs the worker.
- `privilege_broker.pve.admin_command`: the `privilege-broker-admin` command; shows the admins, passkeys and sessions of the database on the broker host, revokes a passkey, ends sessions and recovers an admin, without a network route or a migration.
- `privilege_broker.pve.state_command`: the `privilege-broker-state` command; adds `check-config` to the commands of the core. It uses the function with which the service reads its settings.
- `privilege_broker.pve.policy_command`: the `privilege-broker-pve-policy` command; compares the effective policy of two policy files, without a network call or a write.
- `privilege_broker.pve.environment`: maps environment variables to explicit configuration for the installed commands and names every missing or invalid variable. The libraries do not use it.
- `privilege_broker.pve.dispatcher`: target-side typed dispatcher that re-verifies the lease and target policy, atomically claims it in a durable SQLite store and runs one fixed argv or the policy-bounded snapshot prune.
- `privilege_broker.pve.executor`, `executor_client`, `executor_backend`, `executor_loop` and `executor_command`: the API-only pull executor (`privilege-broker-pve-executor`). It verifies the broker's claim reply against the pinned key, executor identity and local policy, records each dispatch durably in SQLite so a request ID runs at most once, calls only the loopback PVE HTTPS API for the six `ct.*` actions, reconciles ended claims read-only, and supports `--check`, `--once` and `--version` without the `server` extra.
- `privilege_broker.pve._ssh_capture` and `privilege_broker.pve._state`: internal helpers for bounded SSH output capture and private atomic JSON publication.
- `privilege_broker.pve.read_policy`, `read_envelope` and `read_audit`: the foundation of the read lane. They decide on a typed read by its risk tier and the target policy, build the capped `pve-read.v1` reply, which is refused if it contains a known form of credential, and append one record without read data to a separate file. A harmless line with the name of a secret and a value also blocks the reply. A test checks that no `read_*` module reaches code that signs, approves or executes.
- `privilege_broker.pve.read_client` and `read_metadata`: the metadata reads of the read lane. The client sends only GET to a closed list of PVE API paths, with a token from a private file, one time limit and a size limit. The readers return only named members with a checked type and leave out each guest that the policy denies. They also leave out a backup, for example a renamed file, if its volume name does not have the usual PVE form or does not name the same guest as `vmid` and `subtype`, because its guest can be a denied one. The time limit cannot interrupt the name resolution of the system, so use an IP address or a hosts entry for the PVE API.
- `privilege_broker.pve.read_command` and `read_service`: the `privilege-broker-pve-read` command, a separate process with its own loopback listener, credential, limits, audit file and counter. It serves the metadata reads. It uses only the standard library, so the packages of the `server` extra, which include WebAuthn, are not necessary. Not there yet: the diagnostic reads (tier R1), a sample unit and an MCP server for reads ([#399](https://github.com/mikomiel/privilege-broker/issues/399)).
- `privilege_broker.unifi`: optional UniFi firewall provider with its models, policy, SQLite state, HTTP routes and execution grants. It has no executor.
- `privilege_broker.updater`: the `privilege-broker-updater` command; `check` reads the approved image, compares it with the running release and verifies the attestation of a newer one. Unless `--no-release-notice` is given, `check` also asks GitHub for the newest release and only prints a notice. `apply` does the same checks, and then replaces the image: it closes the service, makes a backup of the database and tries the new version while the service is closed. It accepts the version, or returns to the earlier image and database. A later run completes an interrupted one. It imports only the standard library.
- `privilege_broker.updater_doctor`: the command `doctor`; it checks a host for an update and changes no file, image, tag or unit. It imports only the standard library.
- `privilege_broker.updater_storage`: the files of an update: the state, the lock, `closed-by-updater` and the backup. The steps in `updater` use it, and `self-upgrade` only its lock and phase. It imports only the standard library.
- `privilege_broker.updater_files`: gets the files of a release from GitHub or from a copied directory, verifies them with `cosign` and unpacks them, for an update of the components or of the updater. It imports only the standard library.
- `privilege_broker.updater_versions`: builds one complete Python environment for each version from those files at its final path, lists the installed versions, names the current one from the link and removes the others. It does not change the link. It imports only the standard library.
- `privilege_broker.updater_exchange`: changes the link to another installed version. It stops the worker, starts it again and tries it for 30 seconds, and goes back after a failure or an interruption. A record next to the version directories says that an exchange is not complete. It also has the record of a new version for the two modules below: it says that the removal of older versions is not complete, and the next run first completes or undoes the change. It imports only the standard library.
- `privilege_broker.updater_components`: the command `upgrade`. It asks a person, uses the three modules above, and lets the new worker check its settings in a transient unit before something stops. It keeps the record of the new version from before the build until older versions are removed. The first installation has no record. It imports only the standard library.
- `privilege_broker.updater_self`: the command `self-upgrade`. It asks a person and changes the version of the updater with the same modules and another base. It removes older versions only after the change. It keeps the same kind of record. It refuses while another run is active or an update of the service is not complete. It imports only the standard library.

A module in `core` imports only other `core` modules, and a test checks this rule.
Providers call `core` with normal function calls. There is no provider registry and
no plugin loader. Names that moved to `core` stay importable from their earlier
module; new code imports them from `core`.

The approval service requires explicitly supplied store, signer and target
policy. Its environment factory requires private deployment configuration;
module import does not start a server or load private state. A missing
identity adapter rejects agent calls. The TLS frontend, credentials, origin
and service isolation are owned by deployment, not by request bodies.

Browser approval signs a short-lived PVE lease but returns only approval
status. The bound agent can fetch that lease and a restricted SSH certificate.
The signer runs only local `ssh-keygen`, not an SSH connection or PVE command.
The bridge, client, worker and dispatcher exist. A generic execution-outcome
API does not. An `approved` request is not an executed operation.

The bridge, client and worker take explicit configuration only: they read no
environment variable and carry no built-in address, path or identity, so a
missing value fails closed. The worker keeps the broker wire contract
unchanged: the lease is fetched once, the certificate is fetched once and the
dispatcher receives `{"action", "ct_id", "lease", "signature"}` on stdin over
fixed non-interactive SSH options. Terminal results are `succeeded`, `failed`,
`unknown` (transport timeout, capture abort, no valid dispatcher answer or a worker
stop during dispatch; never retried), `error`,
`denied`, `cancelled` and `expired`. Worker-generated error summaries use known
phase/status classifications, not raw upstream exception details. The default
POSIX SSH adapter bounds capture while reading, and stored output excerpts
and lifted dispatcher strings have separate limits. Executor output is still
operational data and must not contain credentials. A consumed certificate is
never re-requested.

The client rejects redirects instead of carrying its mTLS context outside the
configured endpoint. The bridge and worker share private atomic publication
for pending inputs and terminal results; failed writes clean up their temporary
files. Result publication precedes input removal so the reader handoff cannot
look like a missing request. The worker retries classified broker-availability
failures, including interrupted response framing, but makes final status
refusals terminal. Deployers must run one poller per state directory.
[Configuration](configuration.md#agent-bridge-and-worker) owns the detailed
transport, publication and cleanup limits.

The authenticated agent reads its request through
`GET /v1/broker/requests/{request_id}`; only the original mTLS identity and
observed source address may read it, and a cross-identity read is refused
without disclosing any request field. The response carries the approval
lifecycle as `status` (`pending`, `approved`, `denied`, `expired` or
`cancelled`; `approved` means authorized) plus a separate `execution_state`
from a closed vocabulary. Approval, lease fetch and certificate issuance are
authorization events, never execution evidence:

| Certificate | Report of the worker | `execution_state` |
| --- | --- | --- |
| Not fetched | - | `not_executed` |
| Fetched | None | `awaiting_report` |
| Fetched | One | The reported state: `succeeded`, `failed`, `refused` or `uncertain` |
| Fetched | Two different ones | `uncertain` |

`awaiting_report` does not say that the operation runs, ran or did not run. PVE
does not use the state `executing`.

A request in pull mode has no certificate. An executor claims it instead. No route
creates such a request yet:

| Claim | Result of the executor | `execution_state` |
| --- | --- | --- |
| Not claimed | - | `not_executed` |
| Claimed | None, and the grant is valid | `claimed` |
| Claimed | None, and the grant ended | `awaiting_report` |
| Claimed | One | The reported state: `succeeded`, `failed`, `refused` or `uncertain` |
| Claimed | Two different ones | `uncertain` |

The executor reports with `POST /v1/pve/requests/{request_id}/result`. The broker
accepts a result only from the identity that claimed the request, also after the end
of the grant, as long as the request exists. `execution_report` then also has
`execution_source: "executor"` and `verified: true`. This says that the result came
from the executor that claimed the request. It does not prove the state of the target.
The next paragraphs are about the worker, but the rules for the same and for a
different report apply to both.

A worker reports with `POST /v1/broker/requests/{request_id}/result` and a body
such as `{"state": "succeeded", "code": "OPERATION_SUCCEEDED"}`. The broker
accepts a report only from the original mTLS identity and source address, and
only after the certificate was fetched. A late report is accepted as long as the
request exists.

A report is a claim and not proof. The bridge uses the same identity as the
worker, so the broker cannot know which of them sent it. The status reply thus
has `execution_report` with the code, the time and `verified: false`. The broker
never uses a report to give, renew, repeat or refuse authority. Check the target
before you request the same operation again.

The same report again changes nothing. A different report makes the outcome
`uncertain` with the code `CONFLICTING_REPORTS`, and the reply is 409
`result_conflict`. No later report changes this. `reported_at` is then the time
of the conflict. The audit log keeps both reports with their times.

A worker that will report sends the header `Execution-Report: expected` with its
certificate request. The header has no effect on the certificate. Without it, a
missing report is normal for that worker.

`GET /v1/broker/requests` lists the requests of the agent that calls it, for example after a
create call whose reply was lost. It has only the requests that the same caller can
read one by one: the same mTLS identity and the same observed source address. An
executor gets HTTP 403. The order is the creation time, newest first, and then the
request ID, also from high to low. The reply is
`{"requests": [...], "next_cursor": ...}`. Each item has `request_id`, `action`,
`target_kind`, `target_id`, `execution_mode`, `status`, `execution_state`,
`pickup_state`, `pickup_deadline`, `has_result`, `created_at` and `expires_at`.
`execution_mode` is `ssh` or `pull`; a request from before this field existed is `ssh`.
The states have the same meaning and deadlines as in the read of one
request, so a request on [hold](configuration.md#hold-after-an-approval) is `pending`
without a pickup state, and the list also stores an expiry that it finds. `has_result` says that a
report or a result is stored, not that the operation succeeded.

The query accepts `status` (`pending`, `approved`, `denied` or `expired`), `limit`
(`1` to `100`, default `20`) and `cursor`, the `next_cursor` of the page before.
`status` selects by the status that the reply shows, before the limit applies. A
cancelled request is only in the list without `status`. Use the same `status` for the
next pages. `next_cursor` is `null` on the last page. A client must not make or
change a cursor. The broker refuses an unknown, a repeated or an invalid parameter with
HTTP 422. No request is in two pages, and a new request does not push another one out of
the next pages. A request that is created in the same second as the last one of a page can
appear in the next page. A page can have fewer requests than `limit`, also none, when
retention deletes some during the call, or when the status of one changes during a call
with `status`; continue until `next_cursor` is `null`. The list
does not have a request without a stored creation time, which only release 0.4.0 or
earlier creates. The index `idx_broker_requests_requester_created` of schema step 16
serves each page.

The create reply of both providers contains `approval_url`, the same link as in
the notification. The create and status replies contain `expires_at`, the
deadline of the present phase, and `poll_after_seconds`, the advised time until
the next status call:

- 5 while the request waits for a decision or for its pickup.
- 15 while a UniFi operation runs, or while a PVE worker that said that it will
  report has not reported yet.
- `null` in every other state, because the client does not have to wait. A late
  UniFi result can still replace `uncertain`, and a late PVE report can still
  replace `awaiting_report`.

A client that loses the reply to a create call of either provider can repeat the
call without a second request. For that, it sends an `Idempotency-Key` header
with a new UUID for each operation, and the same UUID with the same body when it
repeats the call:

- The reply to a repeated call has the status 200 instead of 201. It contains
  the first request with its present status and deadline. The repeated call does
  not change the deadline, and the operator gets no second notification.
- A repeated call also finds the first request when the policy has changed or
  when the identity has too many pending requests. It counts against the
  request limit of the route.
- A different body or source address gets 409 with the code
  `idempotency_conflict`.
- A key belongs to one provider and one mTLS identity. Another identity with the
  same key gets its own request.
- A client must not repeat a key more than one hour after the first call. After
  that time, the broker can have deleted the request.

Without the header, each call creates a request.

A PVE or UniFi request has two separate time limits. The operator must decide
within 300 seconds of creation. The approval of a sensitive operation starts with a
[hold](configuration.md#hold-after-an-approval) of 15 seconds by default, in which nobody can pick
it up. After approval, the executor must pick up the
request before a second deadline, or the approval ends unused:

- PVE: the worker must fetch the certificate before the decision deadline, or
  within 60 seconds of the approval or its hold if that is later. After a hold, this
  time ends at the latest 60 seconds after the decision deadline, when a worker stops
  asking. The worker runs one
  operation at a time, so an early approval can wait for another operation. The
  lease (at most 300 seconds) and the certificate (120 seconds) keep their own
  limits.
- UniFi: the executor must claim the request within 90 seconds of the approval or
  its hold. The grant then starts at the claim and lasts 90 seconds. An approval can thus
  give authority for up to 180 seconds after its hold, also after the decision deadline.

During the hold, the agent of either provider reads the `status` `pending`, and `null` for
`pickup_state` and `pickup_deadline`, as before the decision. An earlier worker takes the refusal
of a lease as final, so it must not read `approved` before the pickup is possible. The
additional field `approval_held_until` says that the request is approved and gives the first
second in which a pickup is possible, in Unix seconds. Only a reply during a hold has this field.
The list of the UniFi requests has the same `status`, but not this field. The pages of the
operators show the status `approved` with the `pickup_state` `held`. A lease, certificate or claim
call during the hold gets 409 with the code `request_state_conflict`. A cancellation by the agent
succeeds during the hold: the agent reads `pending`, and a cancellation only takes authority away.

`pickup_deadline` in a status response is this second deadline. It is `null`
without an approval, and also for a request that an earlier version approved.
`pickup_state` is `waiting`, `picked_up`, `expired_unused`, `withdrawn` or `null`; `picked_up`
is not execution evidence. Until the pickup, a signed-in admin can
[withdraw the approval](configuration.md#withdraw-an-approval). The `status` is then
`cancelled` and the `pickup_state` is `withdrawn`. The write transactions of the pickup and
the withdrawal exclude each other, so only one of them succeeds. The status reply of both providers for the agent also
has `expires_at`: the decision deadline, and after approval the pickup deadline.

## Supported interfaces

The installed distribution is `privilege-broker` (import `privilege_broker`),
Python 3.11 or newer. The approval service, its UniFi provider, the operator UI, the admin command
and `privilege-broker-state check-config` need the `server` extra. The dispatcher, the worker, the bridge,
the client, the read lane, the policy command and the other `privilege-broker-state` commands need only the base package. These are the supported surfaces at this stage:

| Interface | Entry point | Purpose |
| --- | --- | --- |
| Approval service | `privilege_broker.pve.service.create_broker_app(...)` | FastAPI app over an explicit `BrokerStore`, `LeaseSigner`, identity extractor, policy and optional certificate signer |
| Approval HTTP API | `GET /` (passkey-gated operator console); `POST /v1/operator/session/options`; `POST /v1/operator/session`; `POST /v1/operator/logout`; `GET /v1/operator/requests`; `POST /v1/operator/requests/{request_id}/checked`; `POST /v1/operator/requests/{request_id}/withdrawal`; with the Security page also `GET /security`, `GET /v1/operator/security`, `POST /v1/operator/passkeys/options`, `POST /v1/operator/passkeys/complete`, `POST /v1/operator/changes` and `POST /v1/operator/changes/{change_id}/apply`; `POST /v1/broker/requests`; `GET /v1/broker/requests`; `GET /v1/broker/requests/{request_id}`; `GET /v1/broker/requests/{request_id}/approval` (browser page); `POST /v1/broker/requests/{request_id}/approval` (assertion); `GET /v1/broker/requests/{request_id}/approval/options`; `POST /v1/broker/requests/{request_id}/denial`; `POST /v1/broker/requests/{request_id}/cancel`; `GET /v1/broker/requests/{request_id}/lease`; `POST /v1/broker/requests/{request_id}/certificate`; `POST /v1/broker/requests/{request_id}/result`; `GET /v1/broker/requests/{request_id}/status`; `POST /v1/broker/enrollments`; `GET /v1/broker/enrollments/{enrollment_id}/options`; `POST /v1/broker/enrollments/{enrollment_id}/complete`; `GET /v1/broker/enroll/{enrollment_id}`; `GET /v1/broker/register` (browser page); `POST /v1/broker/registrations/options`; `POST /v1/broker/registrations/complete`; `GET /v1/broker/lease-public-key`; `GET /health`; `GET /ready` and `GET /metrics` (with a monitoring token); the [PVE executor routes](configuration.md#pve-executor-routes) (with configured executors) | Typed request, passkey approval, enrollment, registration for a recovery or an invitation, operator history console that can mark an unknown outcome as checked and withdraw an approval, one-time lease and certificate, lifecycle status. The agent reads `GET /v1/broker/requests/{request_id}` and lists its own requests with `GET /v1/broker/requests`; the browser polls `/status`. `create_broker_app_from_env` is the deployment factory described in [configuration](configuration.md) |
| Operator UI | `privilege_broker.ui.labels`, `privilege_broker.ui.view_models`, `privilege_broker.ui.operator`, `privilege_broker.ui.admin` | Deployer-owned display labels, semantic diffs and history rows, passkey-gated console routes, the routes of the [Security page](configuration.md#security-page-security) (off by default) and packaged HTML templates |
| Agent bridge | `privilege_broker.pve.bridge.ApprovalBridge` with `BridgeConfig` | Create a typed request, publish pending input atomically, read the worker status |
| Broker client | `privilege_broker.pve.client.BrokerClient` with `BrokerClientConfig` | mTLS HTTPS calls with explicit trust material; redirects refused |
| Bridge command | `privilege-broker-bridge` | Answer one request or status frame for a program in another account or on another host |
| MCP server | `privilege-broker-mcp` (Go, `mcp-server/`) | Offer request and status to an MCP client through the bridge command |
| Execution worker | `privilege_broker.pve.worker.WorkerConfig`, `process_pending_once`, `run` | Poll approvals, fetch the lease and certificate, dispatch, publish the result |
| Admin command | `privilege-broker-admin` | Show the admins, their passkeys and their sessions on the broker host, revoke a passkey, end sessions and recover an admin |
| Worker command | `privilege-broker-worker` | Run the worker from environment variables with one lock per state directory; `--check` tests the start and changes nothing |
| State command | `privilege-broker-state in-progress`, `backup`, `schema`, `ready`, `facts` or `check-config` | Find work in progress, write a checked copy of the database, show its schema step, check that the running service is ready, show its lease key and the last calls of its components, or check the settings; the command itself never writes to the database |
| Audit command | `privilege-broker-audit export` or `verify` | Copy new audit rows to files, or compare the files with the database; it only reads the database |
| Read lane | `privilege-broker-pve-read` with `POST /v1/pve/reads`, `GET /health` and `GET /metrics` | Serve typed metadata reads from the PVE API to verified requesters; `--check` tests the settings, the files and one call to PVE and changes nothing. [Configuration](configuration.md#read-lane) describes it |
| Policy command | `privilege-broker-pve-policy compare` | Compare the effective policy of the broker file and of a dispatcher file; it reads the two files only |
| Target dispatcher | `privilege-broker-dispatcher` or `python -m privilege_broker.pve.dispatcher` | Verify the lease, claim it durably, run one fixed argv or the policy-bounded prune |
| Policy and lease helpers | `privilege_broker.pve.common`, `privilege_broker.pve.authorization` | Version 2 and 3 policy, canonical payloads, lease signing and verification, certificate argv |
| Notifications | `privilege_broker.notifications` | Server-owned Discord, ntfy or Apprise API delivery with credential-safe errors |
| Updater command | `privilege-broker-updater check` or `apply` | Report an approved and attested newer release (`check` also names a newer public release) and change nothing, or install it with a backup, a closed trial and a return; `apply` runs as root |
| Host check for updates | `privilege-broker-updater doctor` | [Check a host for an update](updater.md#check-the-host) and change no file, image, tag or unit |
| Component update | `privilege-broker-updater upgrade X.Y.Z` | Install a release of the bridge, the worker and the MCP server on their host after a question, with a trial of the worker and a return; runs as root in a terminal |
| Update of the updater | `privilege-broker-updater self-upgrade X.Y.Z` or `--return` | Install a verified release of the updater after a question, or go to the other installed one; runs as root in a terminal |

Install and inspect the command from a clean environment:

```sh
uv build
uv venv /tmp/privilege-broker-venv
uv pip install --python /tmp/privilege-broker-venv/bin/python dist/*.whl
cd /tmp
/tmp/privilege-broker-venv/bin/python -I -m privilege_broker.pve.dispatcher --help
```

The second interpreter invocation runs outside the checkout with `-I`, so the
source tree cannot shadow the installed wheel. The wheel is self-contained
Python with explicit configuration: no private path, host name, credential or
service is required to install it or to read the dispatcher help.

The dispatcher CLI takes `--policy`, `--lease-public-key`, `--claim-db` and
`--lxc-conf-dir`, with optional `--sudo-path`, `--pct-path`, `--command-timeout`
and `--check`. The worker command reads the environment variables in
[Configuration](configuration.md#worker-command), and the read lane those in
[Read lane](configuration.md#read-lane). Every other interface is a
library call whose configuration is explicit constructor input.

### Known limits

- A generic execution-outcome API is not designed yet.
- At-most-once dispatch is bound to one host and one claim database; a
  migration-capable target needs broker-side executor binding first.
- The default dispatcher capture adapter requires POSIX pipes, and `pct`,
  `sudo`, TLS, trust roots and the state directory are deployer-owned.
- WebAuthn coverage uses software authenticators. CI runs the pages only in Chromium
  with virtual passkeys; no acceptance of another browser or a hardware passkey is claimed.
- [The release process](releases.md) describes the GitHub Release and the
  container image built from its version tag. Production deployment requires
  separate acceptance.

### UniFi firewall provider

The optional provider uses the shared credential store and audit journal.
It binds a browser passkey challenge to one immutable proposal for a
user-defined firewall policy (`create`, `update`, `delete`), zone-pair policy
ordering (`reorder`), a single-zone-pair policy batch (`policy_batch`, up to 20
steps with optional final ordering), or an opted-in site traffic-matching list
(`traffic_list_create`, `traffic_list_update`, `traffic_list_delete`). The
configured UniFi executor atomically claims an approved request and receives a
signed grant for that proposal. A result is accepted from that executor and
shown to the original requester (`policy_batch` reports bounded `result.batch`
details, omitted from list summaries to keep responses compact). The requester
can also list its own requests
through `GET /v1/unifi/requests` with non-secret summary fields only, optional
effective-status filtering, and a bounded limit. The maintenance task
[stores the expiry](configuration.md#stored-expiry) of the requests of both providers. It also prunes expired, denied, withdrawn
and completed rows past `request_retention_seconds` from
`unifi_broker_requests` without deleting `broker_audit_events` rows, and never
deletes unreconciled claims without a stored result. PVE requests have an optional
[retention](configuration.md#retention-of-pve-requests). Only the optional
[audit retention](configuration.md#audit-retention) deletes audit rows. See the deployment
requirements in [configuration](configuration.md#unifi-firewall-approvals).

## Compatibility

The wire versions remain `pve-operate-v1`, `pve-approval-v1` and
`pve-execution-v1`. Existing approval tables and PVE canonical payloads are
retained. The service changes the schema at startup in numbered steps;
[broker database](database.md) owns the upgrade, the return to an earlier
release and the restore. See [configuration](configuration.md) for the exact
service requirements.

There is no implicit shared temporary database, ephemeral default signer,
import-time autostart or default source of certificates. The factory closes its store through ASGI lifespan, after the
maintenance task has stopped. FastAPI owns
notification tasks instead of untracked daemon threads. The sender uses
standard-library HTTP, English labels and UTC expiry, not a private HTTP
helper or deployment-specific locale.

The HTTP boundary rejects non-integer target IDs and validates Ed25519 SSH
keys with the same validator used for certificate issuance. A valid RSA key
cannot enter an approval flow that could never issue its certificate. These
refusals do not change valid PVE canonical requests. WebAuthn library errors
become refusals, not successful approval or raw provider exceptions.
Authenticator data must have no CBOR tags, indefinite lengths or floats, and
only shortest heads. The `authenticatorData` of an assertion and the
`attestationObject` of a registration can each have at most 16 KiB.

A key must be one line of printable ASCII, at most 512 characters, with
canonical base64. The service stores the key without its comment, so the
request digest does not cover a comment. Certificate issue compares the
submitted key with the stored key, signs the stored key and releases the
certificate only when it holds that key.

## Verification and limits

[`examples/pve_authorization.py`](../examples/pve_authorization.py) is a library
demonstration, not an authorization service. It uses ephemeral keys in memory and
synthetic data, and performs no network access, passkey approval, certificate
signing or PVE operation.

Synthetic tests cover source/identity isolation, enrollment bootstrap,
challenge and request expiry, altered keys, denial, scoped leases, one-time
and concurrent certificate fetching, database permissions and audit content.
Local certificate tests use real generated keys and `ssh-keygen`.

Synthetic end-to-end tests run the real approval service, SQLite store, lease
signer, ssh-keygen CA, bridge and worker, and invoke the dispatcher as a fresh
process; only the TLS transport, SSH and `pct` are substituted. They cover an
allowed dispatch, denial, expiry, a tampered lease, concurrent workers and an
uncertain timeout, and assert that no path dispatches twice.

Software-authenticator tests exercise actual WebAuthn CBOR, P-256 signatures,
RP/origin/challenge checks, user-presence and user-verification flags, counter
rollback and wrong signing keys. The flows `scripts/browser_*_flow.py` run the pages in
Chromium with virtual passkeys. These tests do not prove physical user presence,
compatibility with other browsers, production TLS, notification delivery or a PVE effect.
Rate-limit storage and notification tasks are process-local; the notification
of a request is not durable. Product acceptance remains incomplete.

## Remaining product stages

The dispatcher is the authoritative target-side boundary. It re-verifies the
lease signature, audience, profile, TTL, execution digest and scope, then
re-reads the target policy from the node's own file. Only then does it check
container locality, so a wrong node answers `not_on_this_node` (exit 3) before
touching the claim store and the worker may present the same lease to the next
node. It then claims the lease with an atomic `INSERT OR IGNORE` before running
one fixed argv through `sudo pct`, never a shell. A repeat presentation returns
the stored result with `replayed`; a claim left `CLAIMED` by a dead process
becomes `UNKNOWN` and is never re-executed. `ct.snapshot_prune` deletes only broker-owned snapshots older than the policy
retention and reports what it deleted, kept, failed or deferred.

The specifications under `openspec/specs/` state the current requirements. The
archived [PVE extraction change](../openspec/changes/archive/2026-11-15-extract-pve-foundation/proposal.md)
and [service core split](../openspec/changes/archive/2026-12-24-split-service-core/proposal.md)
record how they were reached. Consumer pinning, deployment and live PVE
acceptance belong to the deployer, and this repository is not evidence of them.

PVE is the default provider. The UniFi firewall provider is enabled by
configuration and uses a separate executor. Each provider keeps notification,
authorization, dispatch and execution outcome distinct.

## Provenance

The extraction uses the owned ai-agents snapshot
`75b8271722c3b5ec6262708fcd227cd6835fcef4`:

| Original file | Product boundary |
| --- | --- |
| `MCPs/servers/_pve_common.py` | Policy, canonicalization and the mTLS broker client; no transport server |
| `MCPs/servers/pve_ssh_broker.py` | Authorization and certificate argv |
| `MCPs/servers/pve_ssh_broker_service.py` | Approval store, service, passkey UI and certificate signer |
| `MCPs/servers/pve_broker_mcp.py` | Agent bridge: request validation, ephemeral key, input publication |
| `MCPs/servers/pve_broker_worker.py` | Poll-and-dispatch worker: lease/certificate fetch, node failover, result files |
| `MCPs/servers/_discord_notify.py` | Server-owned notifications, adapted to standalone HTTP and UTC |
| `MCPs/tests/test_pve_ssh_broker*.py` | Ported synthetic contract tests, supplemented by real local crypto tests |
| `MCPs/tests/test_pve_broker_mcp.py`, `MCPs/tests/test_pve_broker_worker.py` | Ported synthetic bridge and worker tests |

Private source history, deployment configuration, trust roots, credentials
and runbooks are not copied. The deployer decides when a consumer uses this
package; this repository is not evidence of it.
