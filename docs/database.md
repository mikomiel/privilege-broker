# Broker database

The approval service keeps requests, decisions, passkeys, operator sessions and
the audit log in one SQLite database. `PVE_BROKER_DATABASE` gives its path. This
page is for a deployer who upgrades or restores that database, and for a
contributor who changes its schema. The claim database of the
[dispatcher](configuration.md#target-dispatcher) is a different file and is not
part of this page.

## Upgrade

The database holds the number of its last schema step in `PRAGMA user_version`.
At start, the service runs the missing steps and stores the new number in one
transaction. If a step fails, the database keeps its earlier schema, data and
number, and the service does not start. If another process holds the database,
the service waits for at most 5 seconds for WAL mode and at most 5 seconds for
the write transaction, and then does not start. A start with the last number
runs no step and writes nothing to the schema.

Release 0.7.0 and earlier did not store a number. The service accepts the
database of each of these releases.

Make a backup before each upgrade:

1. Stop the service. A decision that it stores after the backup is not in the
   backup.
2. Run these commands as the service account. SQLite includes the changes that
   are only in the `-wal` file, which a copy of the main file does not. If the
   release that you run has `privilege-broker-state`, you can use its
   [`backup` command](#check-for-work-and-make-a-backup) instead.

   ```sh
   umask 077
   sqlite3 "$PVE_BROKER_DATABASE" ".backup 'broker-backup.sqlite3'"
   sqlite3 broker-backup.sqlite3 "PRAGMA integrity_check; PRAGMA user_version;"
   ```

3. Write down the time of the backup and the release that made the database.
4. Start the new release.

Protect the backup in the same way as the database.

### The backup of the updater

The [updater](updater.md) makes its own backup before each exchange: the file
`update-backup` next to the database. It belongs to root and stays until the next
update: a return verifies it, writes a staging copy next to the database and renames
that copy into place, keeping `update-backup` intact (with a fallback if an earlier
updater already renamed it onto the database). Do not remove it while an update is
not complete, because it is then the only way back.

After an accepted update, the updater never restores this file. A person can, but
**its use after the opening is dangerous:** it does not have the decisions, sign-ins
and changes of passkeys since the update, and the points of
[Restore a backup](#restore-a-backup) apply. A passkey that you revoked after the
update is active again. The time of the file shows how old it is.

To use it, follow the [manual recovery](updater.md#manual-recovery). Do not only
copy it over the database: an old `-wal` file can damage it. If the service was open
after the backup, also do steps 3 to 6 of [Restore a backup](#restore-a-backup)
while the service is closed.

The first start of release 0.9.0 or later on the database of an earlier release also does
the following:

- It creates one admin for each operator name in `broker_passkeys`, and one
  record for each passkey. The passkeys, their counters and the names do not
  change, so each passkey signs in and approves as before.
- It ends all operator sessions. Sign in again.
- If a passkey exists, it closes the bootstrap enrollment.

## Check for work and make a backup

`privilege-broker-state` runs on the broker host. It only reads the database
file and never migrates it, so it can run while the service runs. Releases 0.9.0
and earlier do not have it. [`ready`](#check-that-the-service-is-ready) and
[`facts`](#show-the-lease-key-and-the-last-calls) call the running service, and
[`check-config`](#check-the-settings) reads only the settings.

| Command | Result |
| --- | --- |
| `in-progress --database FILE` | Status 3 while a request waits for its decision or its pickup, or the grant of a claimed request has no result, each only until its deadline. Else status 0. It prints both numbers |
| `backup --database FILE` | Writes a copy to the standard output, also of the changes that are only in the `-wal` file. Status 0 only for a complete copy that passed the integrity check of SQLite |
| `schema --database FILE` | One line of JSON, for example `{"database": 15, "release": 16}`: the last schema step of the database, and the last step that this release knows. Status 0 also for the database of a newer release, whose number is then higher |

Status 1 means that the command cannot do its work, and status 2 that the
command line is wrong. Each case that `in-progress` counts ends within minutes.
It does not count a PVE operation after the worker fetched its certificate.

As for [`privilege-broker-admin`](#show-the-admins-revoke-a-passkey-and-end-sessions),
the command must run as the account that owns the database. Give the copy its
final name only after status 0:

```sh
umask 077
backup="broker-backup-$(date -u +%Y%m%dT%H%M%SZ).sqlite3"
privilege-broker-state backup --database "$PVE_BROKER_DATABASE" > "$backup.part" &&
  sync "$backup.part" && mv "$backup.part" "$backup" && sync .
```

A `.part` file that stays is not a backup. The command builds the copy in
memory, so it needs free memory of about twice the size of the database.

With the image, run the command in a container and redirect the output on the
host, in place of the line with `privilege-broker-state` above. Replace `BROKER`,
`/STATE` and `IMAGE` as for `privilege-broker-admin`. While the service runs, use
`docker exec` without `-t`:

```sh
docker exec BROKER privilege-broker-state backup --database /state/broker.sqlite3 > "$backup.part" &&
```

If the service is stopped, use a temporary container:

```sh
docker run --rm --network none -v /STATE:/state --entrypoint privilege-broker-state \
  IMAGE backup --database /state/broker.sqlite3 > "$backup.part" &&
```

### Check that the service is ready

`privilege-broker-state ready` calls [`/ready`](configuration.md#readiness) of
the running service. Status 0 is only for a reply of 200. With `--closed`, a call
of `/health` must also get the refusal of the
[closed state](configuration.md#closed-state). Each other result is status 1, and
a wrong command line is status 2. Releases 0.9.0 and earlier do not have this
command.

The command reads the token from the file that
`PVE_BROKER_MONITORING_TOKEN_FILE` names. It calls `127.0.0.1`, on the port of
`--port`, else of `UVICORN_PORT`, else 8940. The image sets `UVICORN_PORT`, which
also [moves the service](configuration.md#container-image). A port outside 1 to 65535
is an error. Releases 0.10.0 and earlier always call port 8940. The command uses
no proxy, follows no redirect and stops after 15 seconds. Run it in the
container of the service:

```sh
docker exec BROKER privilege-broker-state ready
```

### Show the lease key and the last calls

`privilege-broker-state facts` prints one line of JSON. It runs in the container of the
service and gets the times from its [metrics](configuration.md#metrics), with the token of
`ready` and the port of `UVICORN_PORT` (else 8940); it does not accept `--port`. Releases
0.14.0 and earlier do not have it:

```json
{"lease_key": "SHA256:...", "last_calls": {"worker": 1800000000, "bridge": 0, "mcp_server": 0}}
```

`lease_key` is the fingerprint of the public half of the key file in the settings, as
`ssh-keygen -lf lease.pub` shows it. The output has no secret and no identity.

### Check the settings

`privilege-broker-state check-config` checks all settings in its environment, and
the files that they name, with the same code as the start of the service. It opens
no database, writes nothing and makes no network call. `schema` and `check-config`
are not in release 0.12.0 and earlier.

Status 0 means that the settings are valid. Status 1 means that the service would
not start. The message is the one of the start and never has the value of a setting.
A valid setting can still fail later: the command does not open the database and
does not use the SSH certificate key. Run it with the environment file and the
volumes of the service, for example with the image of a new release:

```sh
docker run --rm --network none --read-only --env-file /etc/privilege-broker/broker.env \
  -e PVE_BROKER_DATABASE=/state/broker.sqlite3 -v /etc/privilege-broker/service:/config:ro \
  --entrypoint privilege-broker-state IMAGE check-config
```

## Return to an earlier release

| Earlier release | Result on the upgraded database |
| --- | --- |
| 0.7.0 or earlier | It ignores the number and the tables that it does not know, and starts. An approval or a sign-in that is open during the return needs a new click on its page. |
| A release that knows fewer steps than the number in the database, for example 0.8.0 on the database of 0.9.0 | It reports both numbers, changes nothing and does not start. Restore the backup from before the upgrade, or start the newer release again. |

Release 0.7.0 and earlier accept every row in `broker_passkeys`. A passkey that
was removed stays removed there, because its row is deleted.

Release 0.7.0 and earlier ignore the `Idempotency-Key` of a create call. During
the use of such a release, a repeated call creates a second request.

Release 0.7.0 and earlier have no route for the report of a PVE worker. They
keep the stored reports but do not show them.

Release 0.7.0 and earlier do not know admins. Each passkey in `broker_passkeys`
signs in and approves there, and an approval stores only the operator name.
A session that such a release starts is not valid in a newer release.
It keeps the tables `broker_identity_pending` and `broker_identity_events`, but
does not use them. A passkey that was revoked, or whose admin was removed, has no
row in `broker_passkeys`, so such a release refuses it. Its record stays, because
the public key verifies the earlier events.

Schema step 10 adds the empty table `broker_registrations`. It is for a new passkey
that waits for its confirmation. Such a passkey has no row in `broker_passkeys`, so
it cannot sign in or approve in any release. The bootstrap enrollment and the
[recovery](#recover-an-admin) use the table. The enrollment stores the first admin and
its passkey in one transaction, without a separate confirmation. Release 0.7.0 and
earlier keep the table but do not use it.
A release that knows only 9 steps does not start on this database.

Schema step 11 adds the state of the
[notice](configuration.md#notices-of-identity-changes) and the name of the actor to
`broker_identity_events`. Release 0.7.0 and earlier send no such notice. If you use
such a release and then upgrade again, the newer release sends the notices that are
still `pending`. A release that knows only 10 steps does not start on this database.
A restored backup can contain a notice as `pending` that was sent after the backup, so
the operators can get it again.

Schema step 12 adds two indexes for the approvals that wait, and
[stores the expiry](configuration.md#stored-expiry) of the requests that ended before
the upgrade. It changes their status to `expired`.
Release 0.7.0 and earlier do not store the expiry of a UniFi request. If you use such a
release and then upgrade again, the first maintenance run stores the expiry of the
requests that ended in the meantime, and the alert for an approval that was not picked
up can fire for them. A release that knows only 11 steps does not start on this database.

Schema step 13 adds the [unknown outcomes](configuration.md#unknown-outcomes) of UniFi
operations: when a case was opened, and when and by which admin it was checked. It
opens the cases that exist at the upgrade, and changes one index.
Release 0.7.0 and earlier do not open a case. Their retention deletes a request with the
result `uncertain`, also if its case is open, and keeps a claim without a result. If you
use such a release and then upgrade again, the first maintenance run opens the missing
cases, and the alert for an unknown outcome can fire for them. A release that knows only
12 steps does not start on this database.

Schema step 14 adds the same three columns and one index for the unknown outcomes of PVE
operations, and opens the cases that exist at the upgrade.
Release 0.7.0 and earlier do not open a PVE case. They also store no report and no
announcement of one, so a request that such a release handles is no case after the next
upgrade. A release that knows only 13 steps does not start on this database.

Schema step 15 adds an index on `unifi_broker_requests` for requester-scoped
listing (`requester`, `source`, `created_at DESC`, `request_id DESC`).
Release 0.7.0 and earlier ignore the schema number and keep the index without
using it for listing. A release that knows only 14 steps does not start on this
database.

Schema step 16 adds nine nullable pull-execution columns (`execution_mode`,
`target_kind`, `target_id`, `proposal_json`, `arguments_digest`, `claimed_at`,
`claimed_by`, `grant_expires_at`, `result_verified`) and four indexes on
`broker_requests` (`idx_broker_requests_pull_work`,
`idx_broker_requests_pull_recover`, `idx_broker_requests_requester_created`,
`idx_broker_requests_pull_outcome_due`). Existing rows keep `execution_mode = NULL`
and continue to be treated as legacy SSH rows; they are never reinterpreted.
Release 0.7.0 and earlier ignore the schema number and keep the columns and
indexes without using them. A release that knows only 15 steps does not start on
this database.

Schema step 17 adds the nullable column `hold_until` to `broker_requests` and
`unifi_broker_requests`: the first second in which a pickup is possible after an approval with a
[hold](configuration.md#hold-after-an-approval). It also adds this column to the index
`idx_unifi_work_approved`. An approval that exists at the upgrade has no value and thus no hold.
Release 0.7.0 and earlier ignore the schema number and the column, so an approval that is on hold
can be picked up at once in such a release. A release that knows only 16 steps, for example 0.16.0,
does not start on this database: a return needs the backup from before the upgrade.

The table `broker_enrollments` stays for earlier releases. This release does not
use it, so an enrollment that was open during the upgrade must start again.

If such a release enrolls the first passkey, the next start of a newer release
creates its admin and writes the audit event `passkey_adopted`. That is possible
only while the database never had an admin. Later, a passkey that has no record
cannot sign in or approve, and each start writes `passkey_without_admin`.

Release 0.4.0 and earlier do not store the creation time of a request. If you
use such a release and then upgrade again, the operator history estimates this
time from the deadline and shows these requests last.

Release 0.7.0 and earlier do not count audit events. If you use such a release
and then upgrade again, the event totals in the [metrics](configuration.md#metrics)
do not contain the events from that time.

## Audit retention

The service keeps each audit row, unless `PVE_BROKER_AUDIT_RETENTION_SECONDS`
permits it to [delete old rows](configuration.md#audit-retention). The
[audit export](configuration.md#audit-export) must then run more often than this
limit. A row that is deleted before it is in a file is only in an earlier backup.
The export reports such rows.

## Show the admins, revoke a passkey and end sessions

`privilege-broker-admin` works on the broker host. It has no network route and
needs no passkey.

| Command | Effect |
| --- | --- |
| `list` | Shows the admins, their passkeys with the algorithm, their sessions and the open invitations. Changes no data |
| `revoke REFERENCE` | Revokes one passkey and ends its sessions |
| `revoke REFERENCE --last` | The same, also for the last passkey of an admin |
| `sign-out SESSION` | Ends one session |
| `sign-out --all` | Ends all sessions |
| `recover start` and `recover finish` | [Recover an admin](#recover-an-admin) |

`REFERENCE` and `SESSION` come from `list`. The first characters are sufficient
if only one passkey or session starts with them. The command refuses an empty
value, and `sign-out` without a value or `--all`.

**The last passkey:** if you revoke the last passkey of the broker, nobody can
sign in or approve, and the bootstrap enrollment stays closed.
[Recovery on the host](#recover-an-admin) is then the only way back.
Revoke the last passkey only if it is stolen or unknown.

The commands read the path from `PVE_BROKER_DATABASE` and never migrate the
database, so they also work on the database of an earlier release, except
`recover`. They can run
while the service runs. A revocation has effect on the next decision of the
service. An approval from before the revocation stays usable until its deadline, or until
an admin [withdraws it](configuration.md#withdraw-an-approval).
Each change writes an audit event with the actor `host`.

The command must run as the account that owns the database. Each other account
is refused, also `root`, because it could leave `-wal` and `-shm` files that the
service cannot open.

The image runs the command as the account of the service. Replace `BROKER` with
the name of the container:

```sh
docker exec BROKER privilege-broker-admin list
```

If the service is stopped, use a temporary container with the same image, user
and state directory. Replace `/STATE` with the state directory on the host, and
`IMAGE` with the image and its digest:

```sh
docker run --rm --network none -v /STATE:/state \
  -e PVE_BROKER_DATABASE=/state/broker.sqlite3 \
  --entrypoint privilege-broker-admin IMAGE list
```

Without the image, replace `SERVICE_ACCOUNT`:

```sh
sudo -u SERVICE_ACCOUNT env PVE_BROKER_DATABASE="$PVE_BROKER_DATABASE" privilege-broker-admin list
```

The reference of a passkey is a hash of its credential ID. The records of an
approval use the same reference. The algorithm is `unknown` if this release does
not know it.

A passkey with the status "no active admin has this passkey" gives no authority
now, but an earlier release accepts it. If the database never had an admin, the
next start of the service also adopts the passkey: it creates its admin, and the
passkey can sign in and approve. If the passkey must not become active, revoke
it before that start.

## Recover an admin

Use the recovery if an admin has no usable passkey, or if a person with a stolen
passkey has access. It needs access to the broker host and no passkey. It also works
while the bootstrap enrollment is disabled or used. Releases 0.9.0 and earlier do
not have these commands.

| Command | Effect |
| --- | --- |
| `recover start --admin NAME` | Prints a link for an admin, with the name that `list` shows. An admin that was removed becomes active again at the end |
| `recover start --new-admin NAME` | Prints a link for a new admin |
| `recover finish --code CODE` | Makes the registered passkey the only one of the admin, and ends the admin's sessions |
| `recover finish --code CODE --remove-others` | The same. It also removes all other admins and passkeys, and ends all sessions |

Run the commands as [described above](#show-the-admins-revoke-a-passkey-and-end-sessions).
`recover start` also needs `PVE_BROKER_ORIGIN` with the value of the service, and it
is already set in the container of the service. A temporary container needs it as
another `-e`. The service of this release must have opened the
database one time. An authenticator cannot register again while its passkey is active.
To use the same one, first revoke that passkey, with `--last` if necessary.

1. If a passkey was stolen, first take its authority away. The service can be closed
   or open during this step:

   ```sh
   privilege-broker-admin revoke REFERENCE --last
   privilege-broker-admin sign-out --all
   ```

   Also do this for each other admin or passkey that you do not trust.
2. If the service is [closed](configuration.md#closed-state) or stopped, open or start
   it. The page for the new passkey works only while the service is open. After step 1, a
   person with the stolen passkey cannot sign in or approve in this time. A passkey
   that this person added before, or a hostile admin, keeps its authority until you
   revoke it or until step 5 with `--remove-others`.
3. Start the recovery. The link is shown one time, works for one passkey and is valid
   for 15 minutes. A new start replaces an open recovery:

   ```sh
   privilege-broker-admin recover start --admin NAME
   ```

4. Open the link in a browser and register the new passkey. The page shows a comparison
   code. The passkey has no authority yet, also if another person used the link.
5. Before the 15 minutes are over, enter the code of the person who must have access:

   ```sh
   privilege-broker-admin recover finish --code CODE
   ```

   Add `--remove-others` if another admin or passkey can be hostile. A refusal changes
   no admin, passkey or session. If the page said that the link cannot be used, another
   person possibly used it, and you have no correct code: start again from step 3.
6. Sign in one time with the new passkey. Then run `privilege-broker-admin list`, and
   check each admin and passkey.
7. Check the recent approvals. The recovery does not recall an approval that was not
   picked up yet. It stays usable for at most 5 minutes after the approval.
   [Withdraw](configuration.md#withdraw-an-approval) each one that you do not trust.
   A pickup can come before your withdrawal. Only a closed or stopped service prevents
   each pickup, but it also refuses the withdrawal.

## Restore a backup

A restored database does not contain the decisions that were made after the
backup:

- A passkey that was removed is active again, and so are a removed admin and an
  ended operator session.
- A denied or cancelled request can be pending again.
- A withdrawn approval can be usable again until its deadline.
- A certificate or a UniFi grant that was already picked up can be available a
  second time, so an operation can run twice.
- If the backup is older than the first enrollment, the bootstrap enrollment is
  open again.

Follow these steps:

1. Stop the service. Move the database and its `-wal` and `-shm` files together
   to another directory. Keep them as evidence, because the backup does not
   contain the later audit events. A `-wal` file that stays next to the restored
   database can damage it. If you use the
   [audit export](configuration.md#audit-export), rename its directory and keep it
   as evidence too. Its files can contain events that the backup does not have.
2. Copy the backup to the path of the database. The owner must be the service
   account, and the mode must be `0600`.

   If you have exported audit files, compare them with the restored database
   before you change it. A later change can add audit rows with IDs that the files
   already have. Replace `OLD_DIRECTORY` with the renamed directory:

   ```sh
   privilege-broker-audit verify --database "$PVE_BROKER_DATABASE" --directory OLD_DIRECTORY
   ```

   If the files are newer than the backup, the command returns status 3 and prints
   the last ID in the database. The rows with a higher ID in the files show what
   happened after the backup, for example a new passkey. A backup from release 0.7.0
   or earlier has no schema number, so the command returns status 1 for it.
3. Wait until 5 minutes after the time of the backup. After that time, every
   deadline of a request, a pickup, a lease and a grant in the backup is over.
   The clock of the host must be correct.
4. End all sessions, and compare the passkeys with those that must be active.
   Run the commands as [described above](#show-the-admins-revoke-a-passkey-and-end-sessions),
   with the image of this release or a later one. An earlier release can still
   open the database after them:

   ```sh
   privilege-broker-admin sign-out --all
   privilege-broker-admin list
   ```

   Revoke each passkey that must not be active:

   ```sh
   privilege-broker-admin revoke REFERENCE
   ```

   The command refuses the last passkey of an admin. Read
   [the effect](#show-the-admins-revoke-a-passkey-and-end-sessions) before you
   add `--last`.

5. Keep `PVE_BROKER_ENROLLMENT_ENABLED` unset, unless a new first passkey is
   necessary.
6. If you use the audit export, create a new empty directory for it, with the
   owner and the mode of the first one. The new events use IDs that the old files
   can already have, so do not continue in the old directory.
7. Start the service. Before a new request repeats an operation, check the
   result of the recent operations on the target.

## Add a schema step

`privilege_broker/core/migrations.py` is the only place that creates or changes
a table or an index. Each step has a number, and the last number is the schema
version. The maintainer of the service core gives the numbers, so tell that
person before two pull requests add a step at the same time.

1. Write a function that takes `execute` and runs one SQL statement for each
   call. Append it to `STEPS`. Its position is its number.
2. Do not change a step that is in a release. Correct it with a new step.
3. Do not read a constant or call a function of another module of the broker or
   of a dependency. The step must do the same after that code changes. Write the
   value in the step. The standard library is permitted.
4. Do not use `BEGIN`, `COMMIT` or `PRAGMA journal_mode`. All missing steps run
   in one transaction.
5. Add a nullable column or a table when you can. SQLite can change a `CHECK`
   or a `NOT NULL` rule only with a new table.
6. Create the table of an optional provider too. The schema does not depend on
   the configuration.
7. Work that can take long or that depends on the policy is not a step. Do it in
   the provider, in small transactions, as the UniFi provider does for its scope
   keys.
8. Add `tests/schemas/step-N.sql` with the complete schema after the step, one
   statement on each line. The tests in `tests/test_core_migrations.py` then
   compare the step with this file, and upgrade a database of each earlier
   release and of each earlier step.
9. Keep only active passkeys in `broker_passkeys`, with its four columns. An
   earlier release does not know a column that disables a passkey, so remove the
   row instead.
10. Add a test for the data that the step changes.
11. Describe in this page what an earlier release does with the new schema.
