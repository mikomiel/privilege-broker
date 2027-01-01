# Upgrade

This page is for a person who runs release 0.7.0, 0.8.0, 0.9.0, 0.10.0, 0.11.0,
0.12.0, 0.13.0, 0.14.0, 0.15.0, 0.16.0 or 0.17.0. Releases 0.7.0 to 0.9.0 do not have
`privilege-broker-state`, so make the backup with [`sqlite3`](database.md#upgrade). With
0.10.0 or later, you can use its
[`backup` command](database.md#check-for-work-and-make-a-backup).

You do not need to install the releases between your release and 0.18.0, because the
first start runs all missing database steps. In each row, correct the settings before
the start and use the files of 0.18.0. The schema is then step 17. From 0.16.0 or
earlier, you skip a minor release: upgrade the components directly after the broker,
also if a section says that you can do it later. Where a section installs or approves
0.13.0, 0.14.0, 0.15.0, 0.16.0 or 0.17.0, use 0.18.0. For an updater of 0.13.0 or earlier,
follow [step 4 of From 0.13.0 to 0.14.0](#from-0130-to-0140), also before the service.

For each row, make a backup before the upgrade. From 0.15.0 or earlier, also check each
[policy file for a repeated name](#check-the-policy-files). After the upgrade to
0.18.0, a return to a release from 0.8.0 to 0.16.0 needs a backup that the same or an
earlier release made, also if a section below says that you do not need it. A
[return to 0.17.0](#return-to-0170) needs no backup. For a return to 0.16.0 or earlier,
first do [step 1 of Return to 0.16.0](#return-to-0160). For a return to 0.15.0 or earlier,
also do [step 1 of Return to 0.15.0](#return-to-0150). The sections about a return describe the
way to the release that you ran before the last update. For an older one from 0.10.0 to
0.16.0, also read [Return by more than one update](#return-by-more-than-one-update).

| Upgrade to 0.18.0 from | Read |
| --- | --- |
| 0.17.0 | [From 0.17.0 to 0.18.0](#from-0170-to-0180). The schema stays at step 17. |
| 0.16.0 | The changes in [0.17.0](#changes-in-0170) and [0.18.0](#changes-in-0180). Then [From 0.16.0 to 0.17.0](#from-0160-to-0170). The schema changes from step 16. |
| 0.15.0 | The changes in [0.16.0](#changes-in-0160), [0.17.0](#changes-in-0170) and [0.18.0](#changes-in-0180). Then [From 0.15.0 to 0.16.0](#from-0150-to-0160). The schema changes from step 15. |
| 0.14.0 | The changes in [0.15.0](#changes-in-0150), [0.16.0](#changes-in-0160), [0.17.0](#changes-in-0170) and [0.18.0](#changes-in-0180). Then [From 0.14.0 to 0.15.0](#from-0140-to-0150). The schema changes from step 15. |
| 0.13.0 | The changes in [0.14.0](#changes-in-0140), [0.15.0](#changes-in-0150), [0.16.0](#changes-in-0160), [0.17.0](#changes-in-0170) and [0.18.0](#changes-in-0180). Then [From 0.13.0 to 0.14.0](#from-0130-to-0140). The schema changes from step 15. |
| 0.12.0 | The changes in [0.13.0](#changes-in-0130), [0.14.0](#changes-in-0140), [0.15.0](#changes-in-0150), [0.16.0](#changes-in-0160), [0.17.0](#changes-in-0170) and [0.18.0](#changes-in-0180). Then [From 0.12.0 to 0.13.0](#from-0120-to-0130). The schema changes from step 15. |
| 0.11.0 | The changes in [0.12.0](#changes-in-0120), [0.13.0](#changes-in-0130), [0.14.0](#changes-in-0140), [0.15.0](#changes-in-0150), [0.16.0](#changes-in-0160), [0.17.0](#changes-in-0170) and [0.18.0](#changes-in-0180). Then [From 0.11.0 to 0.12.0](#from-0110-to-0120). The schema changes from step 14. |
| 0.10.0 | The changes in [0.11.0](#changes-in-0110), [0.12.0](#changes-in-0120), [0.13.0](#changes-in-0130), [0.14.0](#changes-in-0140), [0.15.0](#changes-in-0150), [0.16.0](#changes-in-0160), [0.17.0](#changes-in-0170) and [0.18.0](#changes-in-0180). Then [From 0.10.0 to 0.11.0](#from-0100-to-0110). The schema changes from step 14. |
| 0.9.0 | The changes in [0.11.0](#changes-in-0110), [0.12.0](#changes-in-0120), [0.13.0](#changes-in-0130), [0.14.0](#changes-in-0140), [0.15.0](#changes-in-0150), [0.16.0](#changes-in-0160), [0.17.0](#changes-in-0170) and [0.18.0](#changes-in-0180). Then [From 0.9.0 to 0.10.0](#from-090-to-0100). The schema changes from step 8. |
| 0.8.0 | The changes in [0.10.0](#changes-in-0100), [0.11.0](#changes-in-0110), [0.12.0](#changes-in-0120), [0.13.0](#changes-in-0130), [0.14.0](#changes-in-0140), [0.15.0](#changes-in-0150), [0.16.0](#changes-in-0160), [0.17.0](#changes-in-0170) and [0.18.0](#changes-in-0180). Then [From 0.8.0 to 0.9.0](#from-080-to-090). The schema changes from step 7. |
| 0.7.0 | The changes in [0.9.0](#changes-in-090), [0.10.0](#changes-in-0100), [0.11.0](#changes-in-0110), [0.12.0](#changes-in-0120), [0.13.0](#changes-in-0130), [0.14.0](#changes-in-0140), [0.15.0](#changes-in-0150), [0.16.0](#changes-in-0160), [0.17.0](#changes-in-0170) and [0.18.0](#changes-in-0180). Then [From 0.7.0 to 0.8.0](#from-070-to-080). |

For an upgrade to an earlier release, use the upgrade page of that release.

## Supported versions of the components

Update the broker first. A broker of release X.Y works with the worker, the bridge, the
MCP server and the dispatcher of release X.Y and of the previous minor release. For
example, a broker of 0.18 works with components of 0.18 and 0.17. Upgrade a component of
0.16 or earlier directly after the broker.

- Only one earlier minor release is supported. If your update of the broker skips a
  minor release, update the components directly after the broker.
- A newer component with an older broker is not supported, also if it works by chance.

The steps below for one release can tell you more about that release.

A CI test runs the published components of the previous minor release (its last patch)
with the service of each change: one container start, from the request through the MCP
server to the result and its report. "Previous" is relative to the version in the source,
so the components of the newest release are tested first in the pull request of the next
minor release. It does not test each operation or option, and it does not test a UniFi
executor.

### Return by more than one update

This section is only for a return to a release from 0.10.0 to 0.16.0. For 0.7.0, 0.8.0 or 0.9.0,
use only the section of that release: 0.7.0 keeps the present database, and 0.8.0 and 0.9.0 do
not know the closed state that the manual recovery needs.

An update keeps only the version that ran before it. After two updates, for example from
0.16.0 to 0.17.0 and then to 0.18.0, `return`, the image tag
`localhost/privilege-broker:previous` and `update-backup` give 0.17.0, not 0.16.0. For an
older release X.Y.Z, use its section for the settings and the policy files, but put the
programs and the database back as follows. This way was not run as a test.

- **Database:** you need a backup with a schema that X.Y.Z knows. A backup that X.Y.Z or an
  earlier release made is always correct. Do not use `update-backup` without a check, because
  the last update replaced it. None of these releases can use the database of 0.18.0. Without
  such a backup, for example because the installation began with a newer release, you cannot
  return to X.Y.Z with your data.
- **Components:** `upgrade X.Y.Z` refuses while a newer version is current. Stop the worker,
  remove the link with `rm /usr/local/lib/privilege-broker`, and run `upgrade X.Y.Z`. For a
  release without the files that `upgrade` needs, and if the path is a real directory, install
  the components by hand with the guide of that release.
- **Service:** use the [manual recovery](updater.md#manual-recovery). Pull the image of X.Y.Z by
  its digest and use its ID as `image`, and your copy of the earlier backup as `backup`.

## From 0.17.0 to 0.18.0

1. Read the [changes in 0.18.0](#changes-in-0180). No setting changed, and 0.18.0 refuses
   no value that 0.17.0 accepts. The database schema stays at step 17.
2. Upgrade the service in one of these ways:
   - With the [updater](updater.md): run [`approve 0.18.0`](updater.md#approve-an-update).
     The updater of 0.17.0 is sufficient for this. Before your `y`, it shows
     `step 17, no change`. It still makes the backup, the file
     [`update-backup`](database.md#the-backup-of-the-updater), and replaces the file of the
     last update. If you may return to 0.16.0 or earlier and that file is your only backup
     from before step 17, copy it first. If 0.18.0 does not become ready while the service
     is still closed, the updater restores the database and starts 0.17.0 again. After it
     opens 0.18.0, it never restores the backup. With status 3, work is in progress and
     0.17.0 still runs: an active timer tries again.
   - By hand: wait until no request is pending or approved, and the worker or the executor
     has a result for each request. This is a precaution. Stop the bridge, the worker and
     your UniFi executor. Then stop the service and make a
     [backup of the database](database.md#check-for-work-and-make-a-backup). Start 0.18.0
     with the same settings, and then the bridge, the worker and the executor.
3. When 0.18.0 of the service runs, upgrade the worker now or later, for example with
   [`upgrade 0.18.0`](component-updates.md). The behavior of the bridge, the MCP server and
   the dispatcher did not change. If you use the [read lane](configuration.md#read-lane),
   upgrade and restart `privilege-broker-pve-read` to get the new reads.
4. Upgrade the updater with [`self-upgrade 0.18.0`](updater.md#update-the-updater). You can
   do this before or after the service. You do not need to install the units again, because
   only a comment changed in the sample files.
5. Do the [checks after the upgrade](#after-the-upgrade). The console then shows
   `Version 0.18.0` to a signed-in admin.

### Changes in 0.18.0

| Change | Action |
| --- | --- |
| A broker of 0.18 [supports components](#supported-versions-of-the-components) of 0.18 and 0.17, not of 0.16. | Upgrade a component of 0.16.0 or earlier directly after the service. |
| An agent can list its own PVE requests with [`GET /v1/broker/requests`](architecture.md#implemented-source-boundary), at most 60 times per minute. Release 0.17.0 replies 405. The bridge and the MCP server of this project do not use the route. | If your TLS frontend permits only listed methods, permit `GET` on this path for agents. The example frontends permit it. |
| The [read lane](configuration.md#read-lane) has the new reads `guest.config`, `guest.snapshots` and `task.list`. Like the other metadata reads, they need no grant in the policy, only a target that is not denied. | If you use the read lane, read what they show and which PVE privileges they need. |
| When a poll of the worker and its call without a request are due at the same time, the worker now polls first. | None. |
| [`doctor`](updater.md#check-the-host) of the updater has a new first line with its version, and some `ok` lines name in parentheses what was checked. | If you read the output with a script, accept these additions. |
| The updater tries a failed attestation check up to three times. | None. |
| The `server` extra needs FastAPI 0.169.1. The package also has the offline core of a PVE executor, which no program uses. | None. |

### Return to 0.17.0

The database schema is step 17 in both releases, so 0.17.0 starts with the database of
0.18.0. You do not need the backup, and there is no setting to undo.

1. Stop the bridge, the worker and the executor. If you upgraded the components, put 0.17.0
   of them back, for example with [`return`](component-updates.md#return-to-the-other-version),
   also [on each node](node-installation.md#upgrade-or-go-back-to-an-earlier-version) where
   you upgraded the dispatcher. Keep the claim database there. If `upgrade 0.18.0`
   was the first use of `upgrade`, `return` has no 0.17.0 to go to:
   [give the old directory its name back](component-updates.md#first-use).
2. If the updater made the upgrade, use the steps in
   [Return to the earlier version after an update](updater.md#return-to-the-earlier-version-after-an-update)
   and keep the database. Else stop 0.18.0 of the service, and start 0.17.0 with the same
   database and settings.
3. Start the bridge, the worker and the executor. If you use the read lane, restart
   `privilege-broker-pve-read` with 0.17.0, which does not have the new reads.

The updater can stay at 0.18.0. This return by hand was not run as a test.

## From 0.16.0 to 0.17.0

1. Read the [changes in 0.17.0](#changes-in-0170). The approval of a sensitive operation
   now starts with a [hold](configuration.md#hold-after-an-approval) of 15 seconds, also
   without a new setting. 0.17.0 refuses one setting that 0.16.0 accepts: an empty identity
   name in `PVE_BROKER_MTLS_CLIENTS_JSON`.
2. Upgrade the service in one of these ways. The first start changes the database schema
   from step 16 to step 17. **Without the backup from before this start, you cannot return
   to 0.16.0.**
   - With the [updater](updater.md): run [`approve 0.17.0`](updater.md#approve-an-update).
     The updater of 0.16.0 is sufficient for this. Before your `y`, it shows
     `step 16 -> 17` and that a return needs the backup. It makes the backup, the file
     [`update-backup`](database.md#the-backup-of-the-updater) next to the database. It
     replaces the file of the last update. The next update of the service can replace the
     new file, also if that update fails. To keep one of them, copy it before the update
     that replaces it. If 0.17.0 does not become ready while the service is still closed,
     the updater restores the database and starts 0.16.0 again. After it opens 0.17.0, it
     never restores the backup. With status 3, work is in progress and 0.16.0 still runs:
     an active timer tries again.
   - By hand: wait until no request is pending or approved, and the worker or the executor
     has a result for each request. [Check the settings](database.md#check-the-settings)
     with 0.17.0. Stop the bridge, the worker and your UniFi executor. Then stop the service
     and make a [backup of the database](database.md#check-for-work-and-make-a-backup).
     Start 0.17.0 with the same settings, and then the bridge, the worker and the executor.
3. When 0.17.0 of the service runs, you can upgrade the bridge, the worker, the MCP server
   and the dispatcher on
   [each PVE node](node-installation.md#upgrade-or-go-back-to-an-earlier-version) now or
   later, for example with [`upgrade 0.17.0`](component-updates.md). Their behavior did not
   change.
4. Upgrade the updater with [`self-upgrade 0.17.0`](updater.md#update-the-updater). You can
   do this before or after the service. The updater and its sample files did not change, so
   you do not need to install the units again.
5. Do the [checks after the upgrade](#after-the-upgrade). The console then shows
   `Version 0.17.0` to a signed-in admin.

Optional, when 0.17.0 of the service runs:

- **Hold.** Set [`PVE_BROKER_APPROVAL_HOLD_SECONDS`](configuration.md#hold-after-an-approval)
  to a value from `0` to `30` and restart the service. `0` turns the hold off.
- **Apprise.** Send the notifications through an
  [Apprise API server](configuration.md#apprise). Do not set `apprise` before the upgrade:
  0.16.0 does not start with it, also when the updater goes back to 0.16.0.
- **Policy comparison.** [`privilege-broker-pve-policy compare`](configuration.md#compare-two-policy-files)
  shows the differences between the policy file of the service and a copy of the file of a node.
- **Read lane.** [`privilege-broker-pve-read`](configuration.md#read-lane) is a separate
  process that gives agents metadata from the PVE API without an approval. It was not tested
  with a real PVE API, and there is no sample unit yet.

### Changes in 0.17.0

| Change | Action |
| --- | --- |
| The database schema changes from step 16 to [step 17](database.md#return-to-an-earlier-release). It adds one column to each request table and changes one index. An approval that exists at the upgrade has no hold. Release 0.16.0 does not start with the upgraded database. | Keep the backup until you are sure that you do not [return](#return-to-0160). |
| A broker of 0.17 [supports components](#supported-versions-of-the-components) of 0.17 and 0.16, not of 0.15. | Upgrade a component of 0.15.0 or earlier directly after the service. |
| The approval of a sensitive operation starts with a [hold](configuration.md#hold-after-an-approval) of 15 seconds, for PVE and UniFi. Nobody can pick up the request in that time, so each such operation starts at least 15 seconds later. The agent reads `pending` until the end of the hold, and the reply then has the additional field `approval_held_until`. | If you have a program of your own that reads the status, make sure that it accepts this field. If you set `PVE_WORKER_POLL_INTERVAL` to more than 5 seconds for the worker, make it shorter. |
| An admin can [withdraw](configuration.md#withdraw-an-approval) an approval until its pickup. The agent then reads the `status` `cancelled` with the `pickup_state` `withdrawn`. For a UniFi request, the `status` `cancelled` is new. | If you have a program of your own that reads the status, make sure that it accepts these values. If your TLS frontend permits only listed paths, permit `/v1/operator/requests/{request_id}/withdrawal` for operators. The example frontends permit it. |
| The pages show an update of one UniFi rule as a warning also if it removes a filter or has a warning of the level `danger`. Such an update has a hold. | None. |
| The service does not start if `PVE_BROKER_MTLS_CLIENTS_JSON` has an empty identity name. Before, a call without an identity header from an address of that entry counted as verified. | Remove such an entry before the upgrade. |
| `PVE_BROKER_NOTIFY_BACKEND` also takes [`apprise`](configuration.md#apprise). | None. |
| In a message for ntfy, the limit of each text applies after the replacements such as `[.]`, so a text with many dots is cut earlier. `<!` and `<#` are now `<[!]` and `<[#]`. For each backend, the text of a UniFi change can have 260 characters, before 200, and keeps the present name of the rule or list. | None. |
| New commands: [`privilege-broker-pve-policy`](configuration.md#compare-two-policy-files) and [`privilege-broker-pve-read`](configuration.md#read-lane). Nothing starts them. | None. |
| The service has [routes for a PVE executor](configuration.md#pve-executor-routes), which exist only with `PVE_BROKER_EXECUTORS_JSON`. No released part creates a request for them, and no executor program is available. PVE operations continue to use the worker and SSH. | None. Do not set the variable yet. |

### Return to 0.16.0

The database schema is step 17 in 0.17.0 and 0.18.0. Release 0.16.0 does not start, does
not change the database and reports:

```text
the broker database has schema number 17, but this release knows only 16; start the newer release again, or restore the backup from before its upgrade
```

You need a backup from before the first start of 0.17.0 or 0.18.0. If the updater made the
update from 0.17.0 to 0.18.0, `update-backup` is from 0.17.0, and 0.16.0 does not start with
it: use the copy that you kept. A restored database does not contain what happened after the
backup: for example, a passkey that you revoked is active again. It also
does not have the requests and approvals from that time. Their links do not work, the agent
gets `request_not_found`, and the broker no longer shows if such an operation ran. Read
[Restore a backup](database.md#restore-a-backup) before you start. If possible, first wait
until no request is pending or approved, and the worker or the executor has a result for each
request.

If 0.16.0 is not the release that you ran before the last update, use
[Return by more than one update](#return-by-more-than-one-update) for steps 2 and 3.

1. If you use the [read lane](configuration.md#read-lane), stop `privilege-broker-pve-read` and
   disable its unit. No earlier release has this command, and a process that runs continues to
   serve reads after the files are replaced.

   If you use `PVE_BROKER_NOTIFY_BACKEND=apprise`, set `discord` or `ntfy` and put the URL
   for it into the webhook file. Change `PVE_BROKER_NOTIFY_TOKEN_FILE` too: `discord`
   does not start with it. Or remove these three settings. Release 0.16.0 does not start
   with `apprise`. It ignores `PVE_BROKER_APPROVAL_HOLD_SECONDS` and
   `PVE_BROKER_EXECUTORS_JSON`, so you can keep them, but it has no hold. For a return to
   0.10.0 or earlier, also with ntfy: these releases know only Discord. Put a Discord webhook
   URL into the webhook file, or remove `PVE_BROKER_NOTIFY_WEBHOOK_FILE`.
2. Stop the bridge, the worker and the executor. Put 0.16.0 of the components that you
   upgraded back, for example with
   [`return`](component-updates.md#return-to-the-other-version), and
   [on each node](node-installation.md#upgrade-or-go-back-to-an-earlier-version). On a
   node, keep the claim database. If `upgrade 0.17.0` was the first use of
   `upgrade`, `return` has no 0.16.0 to go to:
   [give the old directory its name back](component-updates.md#first-use).
3. Restore the database and start 0.16.0 of the service:
   - If the updater made the upgrade, use the steps in
     [Return to the earlier version after an update](updater.md#return-to-the-earlier-version-after-an-update)
     with `update-backup`, and do steps 3 to 6 of
     [Restore a backup](database.md#restore-a-backup) while the service is closed.
   - Else stop the service, [restore your backup](database.md#restore-a-backup) and start
     0.16.0.
4. Start the bridge, the worker and the executor. Before a new request repeats an operation,
   check the target: the operation can already have run.

Components of 0.16.0 that you did not upgrade stay as they are, and the updater can stay at
0.17.0. The refusal of 0.16.0 to start was tested with the source of both releases and an
empty database. This return by hand was not run as a test.

## From 0.15.0 to 0.16.0

1. Read the [changes in 0.16.0](#changes-in-0160). No setting changed. 0.16.0 refuses
   one policy file that 0.15.0 accepts: [check the policy files](#check-the-policy-files).
2. Upgrade the service in one of these ways. The first start changes the database schema
   from step 15 to step 16. **Without the backup from before this start, you cannot return
   to 0.15.0.**
   - With the [updater](updater.md): run [`approve 0.16.0`](updater.md#approve-an-update).
     The updater of 0.15.0 is sufficient for this. Before your `y`, it shows
     `step 15 -> 16` and that a return needs the backup. It makes the backup, the file
     [`update-backup`](database.md#the-backup-of-the-updater) next to the database. The
     next update of the service can replace this file, also if that update fails. Before that,
     copy it to keep it. If 0.16.0 does not become ready while the service is still closed,
     the updater restores the database and starts 0.15.0 again. After it opens 0.16.0, it
     never restores the backup. With status 3, work is in progress and 0.15.0 still runs:
     an active timer tries again.
   - By hand: wait until no request is pending or approved, and the worker or the executor
     has a result for each request. [Check the settings](database.md#check-the-settings)
     with 0.16.0. Stop the bridge, the worker and your UniFi executor. Then stop the service
     and make a [backup of the database](database.md#check-for-work-and-make-a-backup).
     Start 0.16.0 with the same settings, and then the bridge, the worker and the executor.
3. When 0.16.0 of the service runs, upgrade the dispatcher on
   [each PVE node](node-installation.md#upgrade-or-go-back-to-an-earlier-version). You can
   upgrade the bridge, the worker and the MCP server now or later. Their behavior did not
   change.
4. Upgrade the updater with [`self-upgrade 0.16.0`](updater.md#update-the-updater). You can
   do this before or after the service. You do not need to install the units again, because
   the sample files of the updater did not change.
5. Do the [checks after the upgrade](#after-the-upgrade). The console then shows
   `Version 0.16.0` to a signed-in admin.
6. Optional: change to [version 3 of the target policy](configuration.md#target-policy).
   First make sure that the service and **every** dispatcher run 0.16.0. Keep a copy of
   each version 2 file. Then change the policy files, and restart the service. A dispatcher
   of 0.15.0 refuses a version 3 file, so it refuses each operation on its node.

### Check the policy files

A version 2 file can have the same name two times in one JSON object, for example two
lists for `ct.start`. Release 0.15.0 uses only the last value. Release 0.16.0 refuses
the file: the service does not start and says that the file cannot be read as JSON, and a
dispatcher refuses each operation.

Before the upgrade, run this command for the policy file of the service and for the file
on each PVE node. Replace `POLICY_FILE`. The command needs only Python. For a good file,
it prints nothing and ends with status 0:

```sh
python3 -c 'import json, sys
def unique(pairs):
    if len(dict(pairs)) != len(pairs):
        names = [name for name, _ in pairs]
        sys.exit("repeated name: " + ", ".join(sorted({n for n in names if names.count(n) > 1})))
    return dict(pairs)
json.load(open(sys.argv[1], encoding="utf-8"), object_pairs_hook=unique)' POLICY_FILE
```

If it names a repeated name, keep one entry. To keep the present grants, keep the last one.

### Changes in 0.16.0

| Change | Action |
| --- | --- |
| The database schema changes from step 15 to [step 16](database.md#return-to-an-earlier-release). It adds columns and indexes for a later way to execute PVE operations. Nothing uses the new columns yet. Release 0.15.0 does not start with the upgraded database. | Keep the backup until you are sure that you do not [return](#return-to-0150). |
| A broker of 0.16 [supports components](#supported-versions-of-the-components) of 0.16 and 0.15, not of 0.14. | Upgrade a component of 0.14.0 or earlier directly after the service. |
| The service and the dispatcher refuse a policy file with a repeated name. | [Check the policy files](#check-the-policy-files) before the upgrade. |
| The [target policy](configuration.md#target-policy) can have version 3. A version 2 file continues to work. In 0.16.0, no operation uses the `vm` grants or the `reads` grants. | None. For version 3, follow the order in [step 6](#from-0150-to-0160). |
| The history search of the console now finds a PVE request whose text has uppercase letters outside ASCII. | None. |
| The console no longer drops a change of a filter that you make during a refresh. It shows a text when a refresh fails. | None. |

### Return to 0.15.0

The database schema is step 16 in 0.16.0. Release 0.15.0 reports that it knows only 15
steps, does not start and does not change the database. You need the backup from before
the upgrade to 0.16.0. After 0.17.0 or later, `update-backup` can be from 0.16.0 or later,
and 0.15.0 does not start with it. A restored database does not contain what happened after
the backup: for example, a passkey that you revoked is active again, and an operation can
run two times.
Read [Restore a backup](database.md#restore-a-backup) before you start.

If 0.15.0 is not the release that you ran before the last update, use
[Return by more than one update](#return-by-more-than-one-update) for steps 2 and 3.

1. After 0.17.0 or later, first do [step 1 of Return to 0.16.0](#return-to-0160).
   If you use version 3, put the version 2 policy files back, for the service and
   for each node. Release 0.15.0 refuses a version 3 file.
2. Stop the bridge, the worker and the executor. Put 0.15.0 of the components that you
   upgraded back, for example with
   [`return`](component-updates.md#return-to-the-other-version), and
   [on each node](node-installation.md#upgrade-or-go-back-to-an-earlier-version). On a
   node, keep the claim database. If `upgrade 0.16.0` was the first use of
   `upgrade`, `return` has no 0.15.0 to go to:
   [give the old directory its name back](component-updates.md#first-use).
3. Restore the database and start 0.15.0 of the service:
   - If the updater made the upgrade, use the steps in
     [Return to the earlier version after an update](updater.md#return-to-the-earlier-version-after-an-update)
     with `update-backup`, and do steps 3 to 6 of
     [Restore a backup](database.md#restore-a-backup) while the service is closed.
   - Else stop the service, [restore your backup](database.md#restore-a-backup) and start
     0.15.0.
4. Start the bridge, the worker and the executor.

The updater can stay at 0.16.0. This return by hand was not run as a test.

## From 0.14.0 to 0.15.0

1. Read the [changes in 0.15.0](#changes-in-0150). No setting changed, and 0.15.0 refuses
   no value that 0.14.0 accepts.
2. Upgrade the service in one of these ways:
   - With the [updater](updater.md): run [`approve 0.15.0`](updater.md#approve-an-update).
     The updater of 0.14.0 is sufficient for this. It makes the backup. With status 3,
     work is in progress and 0.14.0 still runs: an active timer tries again.
   - By hand: follow the steps by hand in
     [step 3 of From 0.12.0 to 0.13.0](#from-0120-to-0130).
3. When 0.15.0 of the service runs, upgrade the worker now or later, for example with
   [`upgrade 0.15.0`](component-updates.md). Only a worker of 0.15.0 calls the broker while it
   has no request. The behavior of the bridge, the MCP server and the dispatcher did not change.
4. Upgrade the updater with [`self-upgrade 0.15.0`](updater.md#update-the-updater). You can
   do this before or after the service. You do not need to install the units again, because
   the sample files did not change.
5. Do the [checks after the upgrade](#after-the-upgrade). The console then shows
   `Version 0.15.0` to a signed-in admin.

### Changes in 0.15.0

| Change | Action |
| --- | --- |
| A broker of 0.15 [supports components](#supported-versions-of-the-components) of 0.15 and 0.14, not of 0.13. | Upgrade a component of 0.13.0 or earlier directly after the service. |
| The [worker command](configuration.md#agent-bridge-and-worker) also calls `GET /v1/broker/lease-public-key` at the start and then about every 30 seconds. If the call fails, the worker logs one warning and continues. | None with the example frontends. If your TLS frontend permits only listed paths, permit this one on the agent port. Expect about two more lines per minute in its access log. |
| After a successful update, `approve` [compares the lease key and waits for a call of the worker](updater.md#the-check-after-the-update), at most 60 seconds. The status does not change. This needs an updater of 0.15.0 or later, and both versions of the service must be 0.15.0 or later. The update from 0.14.0 thus makes no check, and only an updater of 0.15.0 says so. | None. The first update from 0.15.0 to a later release makes the check. |

New and optional:

- `GET /metrics` has a new [metric](configuration.md#metrics),
  `privilege_broker_component_last_call_timestamp_seconds`. With a worker of 0.15.0, you can use it
  for an alert when the worker makes no calls. It is 0 after a restart of the service, until the first call.
- [`privilege-broker-state facts`](database.md#show-the-lease-key-and-the-last-calls) shows the
  fingerprint of the lease key and the time of the last call of `worker`, `bridge`, and
  `mcp_server` (from the metrics; UniFi clients are not included).
- `Component-Version` now also recognizes `unifi-mcp` and `unifi-executor` for the signed-in
  admin console under `Components`.

### Return to 0.14.0

The database schema is step 15 in both releases, so 0.14.0 starts with the database of
0.15.0. After 0.15.0, you do not need the backup, and there is no setting to undo. After
0.16.0 or later, you [need it](#return-to-0150): restore it, and do not keep the database.

1. Stop the bridge, the worker and the executor. If you upgraded the components, put 0.14.0 of
   them back, for example with [`return`](component-updates.md#return-to-the-other-version). If `upgrade 0.15.0`
   was the first use of `upgrade`, `return` has no 0.14.0 to go to:
   [give the old directory its name back](component-updates.md#first-use).
2. Start 0.14.0 of the service. If the updater made the upgrade, use the steps in
   [Return to the earlier version after an update](updater.md#return-to-the-earlier-version-after-an-update)
   and keep the database. After 0.16.0 or later, do not keep it: do
   [steps 1 and 3 of Return to 0.15.0](#return-to-0150) with this release.
3. Start the bridge, the worker and the executor.

The updater can stay at 0.15.0. CI tries the automatic return of the updater when 0.15.0 does
not start. This return by hand was not run as a test.

## From 0.13.0 to 0.14.0

1. Read the [changes in 0.14.0](#changes-in-0140). No setting of the service changed,
   and 0.14.0 refuses no value that 0.13.0 accepts.
2. Upgrade the service in one of these ways:
   - With the [updater](updater.md): run [`approve 0.14.0`](updater.md#approve-an-update).
     The updater of 0.13.0 is sufficient for this. It makes the backup. With status 3,
     work is in progress and 0.13.0 still runs: an active timer tries again. The updater
     of 0.13.0 can then report a failed update and status 1 instead. Read
     `journalctl -u privilege-broker-updater.service` to see which it is.
   - By hand: follow the steps by hand in
     [step 3 of From 0.12.0 to 0.13.0](#from-0120-to-0130).
3. You can upgrade the bridge, the worker and the MCP server now or later, when 0.14.0
   of the service runs. Their behavior did not change, except that the MCP server has
   `--version`. The behavior of the dispatcher did not change, so a node needs no action.
   Upgrade them as before, or with the
   [component update](component-updates.md) of the updater.
4. Upgrade the updater once by hand. The updater of 0.13.0 or earlier has no
   `self-upgrade`. On a host with such an updater, follow
   [First use of self-upgrade](updater.md#first-use-of-self-upgrade) with the wheel of
   0.14.0. It moves the updater into version directories. For later releases, use
   [`self-upgrade`](updater.md#update-the-updater). You do not need to install the units
   again, because the sample files did not change.
5. Do the [checks after the upgrade](#after-the-upgrade). The console then shows
   `Version 0.14.0` to a signed-in admin.

### Changes in 0.14.0

| Change | Action |
| --- | --- |
| A broker of 0.14 [supports components](#supported-versions-of-the-components) of 0.14 and 0.13, not of 0.12. | Upgrade a component of 0.12.0 or earlier directly after the service. |
| The updater is now installed in [version directories](updater.md#install-the-updater), with a link to the current one. | On a host with an earlier updater, do [First use of self-upgrade](updater.md#first-use-of-self-upgrade) once. After it, do not run `pip` in the directory of the updater. |
| [`check`](updater.md#check-first) now asks `api.github.com` for the newest release and prints one line if there is a newer one, or if the lookup fails. GitHub sees the address of the host. The exit status does not change. | If the host must not or cannot reach GitHub, add `--no-release-notice`. If you read the output with a script, accept the extra line. |
| `approve` of 0.13.0 can report a failed update although work is only in progress. `approve` of 0.14.0 reports status 3 then. If the consent changed during the run and another version runs, its message says so, with status 1. | None. |
| [`doctor`](updater.md#check-the-host) has a new line, `settings check before an update`. `not checked` there does not change the status. | None. If it says `not checked`, you can [check the settings by hand](database.md#check-the-settings) before you approve. |

New and optional:

- [`privilege-broker-updater upgrade`](component-updates.md) installs a release of the
  bridge, the worker and the MCP server on their host, and checks a
  [dispatcher](component-updates.md#update-a-node). Install the
  [updater](updater.md#install-the-updater) and cosign on that host first, and do the
  [first use](component-updates.md#first-use) once. The target must be 0.14.0 or later:
  releases up to 0.13.0 do not have the
  [wheel archives](releases.md), so `upgrade 0.13.0` fails.
- [`privilege-broker-updater self-upgrade`](updater.md#update-the-updater) installs a
  later release of the updater.
- `privilege-broker-updater --version` and `privilege-broker-mcp --version` print the
  version.
- A node can [install from a wheel archive](node-installation.md#install). A dispatcher
  that was installed another way can be
  [replaced](node-installation.md#replace-a-dispatcher-that-was-installed-another-way).

### Return to 0.13.0

The database schema is step 15 in both releases, so 0.13.0 starts with the database of
0.14.0. After 0.14.0, you do not need the backup, and there is no setting to undo. After
0.16.0 or later, you [need it](#return-to-0150): restore it, and do not keep the database.

1. Stop the bridge, the worker and the executor. If you upgraded the bridge, the worker or
   the MCP server, put 0.13.0 of them back. After the first use of `upgrade`,
   [`return`](component-updates.md#return-to-the-other-version) has no 0.13.0 to go to.
   [Give the old directory its name back](component-updates.md#first-use), or install
   0.13.0 again. On a node, keep the claim database.
2. Start 0.13.0 of the service. If the updater made the upgrade, use the steps in
   [Return to the earlier version after an update](updater.md#return-to-the-earlier-version-after-an-update)
   and keep the database. After 0.16.0 or later, do not keep it: do
   [steps 1 and 3 of Return to 0.15.0](#return-to-0150) with this release.
3. Start the bridge, the worker and the executor.

The updater can stay at 0.14.0. After its first use, `self-upgrade --return` has no 0.13.0
to go to. A return of the service or the components to 0.13.0 was not run as a test.

## From 0.12.0 to 0.13.0

1. Read the [changes in 0.13.0](#changes-in-0130). No setting changed, and 0.13.0
   refuses no value that 0.12.0 accepts.
2. If your TLS frontend passes only listed headers, permit the
   [two new headers](#changes-in-0130) on the agent port. You can do this before the
   upgrade, because 0.12.0 ignores them.
3. Upgrade the service in one of these ways:
   - With the [updater](updater.md): [upgrade the updater first](#upgrade-the-updater-first).
     Then run its command [`approve 0.13.0`](updater.md#approve-an-update). It makes the
     backup. Continue only when it ends with status 0. With status 3, work
     is in progress and 0.12.0 still runs: the timer tries again. To see the result, run
     `approve 0.13.0` again later.
   - By hand: wait until no request is pending or approved, and the worker or the
     executor has a result for each request. This is a precaution. Stop the bridge, the
     worker and your UniFi executor. Then stop the service and make a
     [backup of the database](database.md#check-for-work-and-make-a-backup). The schema
     stays at step 15, so this is also a precaution. Start the new service with the same
     settings, and then the bridge, the worker and the executor.
4. Upgrade the bridge, the worker and the MCP server only when 0.13.0 of the service runs.
   After an upgrade by hand, steps 1 and 2 of the [checks after the
   upgrade](#after-the-upgrade) show this; without a monitoring token, use step 1 and the
   container's image. You can upgrade them now or later, because an older component is
   [supported](#supported-versions-of-the-components). They need the new release to report
   their version. The behavior of the dispatcher and the node files did not change.
5. Do the [checks after the upgrade](#after-the-upgrade). The console then shows
   `Version 0.13.0` to a signed-in admin.

### Upgrade the updater first

The updater of 0.13.0 does not upgrade itself. Only the updater of 0.13.0 has `approve`, and only it
checks the settings of the new version before it closes the service, if it
[can repeat the options](updater.md#install-the-units) of your container. The version of the
updater does not depend on the version of the service. On a host with an updater of an
earlier release:

1. [Stop the timer and wait for its run](updater.md#stop-the-updates).
2. [Verify the wheel of 0.13.0 and copy it to the host](updater.md#install-the-updater).
   There, compare the sum. Then run this command and not the others of that section. It
   replaces the earlier version in the same environment:

   ```sh
   /usr/local/lib/privilege-broker-updater/bin/pip install --no-deps --no-index \
       ./privilege_broker-0.13.0-py3-none-any.whl
   ```

3. Make sure that this command ends with status 0. An earlier updater refuses it:

   ```sh
   /usr/local/lib/privilege-broker-updater/bin/privilege-broker-updater approve --help
   ```

4. Run `systemctl enable --now privilege-broker-updater.timer`. You do not need to
   install the units again: only a comment changed.
5. Run [`doctor`](updater.md#check-the-host). It shows what an update still needs on this
   host and changes nothing.

If your units, files or container have other names than the sample units, give them to
`approve` as options. `approve --help` shows the options and their defaults.

### Changes in 0.13.0

| Change | Action |
| --- | --- |
| The worker and the bridge send the header `Component-Version`, and the bridge also `Mcp-Server-Version` for the MCP server. The console shows a signed-in admin these [versions of the components](configuration.md#versions-of-the-components) and the version of the service. | If your TLS frontend passes only listed headers, also if you copied an earlier example, add all lines for both headers from the [nginx example](../examples/frontend/nginx.conf) or the [Caddy example](../examples/frontend/Caddyfile). Without them, all calls work, but the components are `unknown`. |
| Components of 0.12.0 do not send these headers. The console shows them as `unknown`. | None. |
| The MCP server gives its version to the [bridge command](configuration.md#bridge-command) with each create call. A bridge command of 0.12.0 refuses this, and the server then [starts it once more without the version](configuration.md#mcp-server). | None with the bridge command of this project. If `PVE_MCP_COMMAND` starts your own program, accept the optional member `mcp_server_version` in the frame. |
| `GET /metrics` has a new [metric](configuration.md#metrics), `privilege_broker_build_info`, with the version of the service in a label. | None. |
| The updater runs [`check-config`](database.md#check-the-settings) of the new version before it closes the service. If a setting is invalid, [the run fails and the service continues](updater.md#install-the-units). It skips this check, says so and continues, if the container has an option that it cannot repeat, for example `--user`, `--mount` or a volume with `:Z`. | Correct the setting that the message names. The next run tries again. If the check is skipped, [run it by hand](database.md#check-the-settings) before you approve. |
| A run of the updater also fails if the approved version runs already but is not ready within a minute. An earlier updater reported a success without this check. | Before you start the timer again, make sure that the service is [ready](database.md#check-that-the-service-is-ready). |
| There is now a rule for the [supported versions of the components](#supported-versions-of-the-components): the same and the previous minor release, and the broker first. | If a component is older than 0.12.0, upgrade it directly after the service. |

New and optional:

- [`privilege-broker-updater approve`](updater.md#approve-an-update) finds the digest of a
  version, asks you and starts the update. You can still write the
  [consent file](updater.md#consent) by hand.
- [`privilege-broker-updater doctor`](updater.md#check-the-host) checks if a host is ready
  for an update.
- [`privilege-broker-state check-config`](database.md#check-the-settings) checks the
  settings without a start. Before an upgrade by hand, run it with the new release.
- [`privilege-broker-state schema`](database.md#check-for-work-and-make-a-backup) shows the
  schema step of a database and of the release.
- [`privilege-broker-worker --check`](configuration.md#worker-command) tests a start of the
  worker without doing it.
- [`privilege-broker-dispatcher --check`](node-installation.md) tests the files of a node,
  also the claim database, without a request.
- The notes of the GitHub Release [name the digest of the image](releases.md).
- The [first installation](first-installation.md) uses a systemd unit, as the updater
  needs. A service that you started with `podman run` continues to work. To use the updater,
  [move it to the unit](first-installation.md#move-an-existing-podman-run-installation).

### Return to 0.12.0

The database schema is step 15 in both releases, so 0.12.0 starts with the database of
0.13.0. After 0.13.0, you do not need the backup, and there is no setting to undo. After
0.16.0 or later, you [need it](#return-to-0150): restore it, and do not keep the database. The
TLS frontend can keep the lines for the two headers.

1. Stop the bridge, the worker and the executor. If you upgraded the bridge, the worker or
   the MCP server, install 0.12.0 of them again, because a newer component with an older
   service is [not supported](#supported-versions-of-the-components).
2. Start 0.12.0 of the service. The updater refuses a version that is older than the running
   one. If it made the upgrade, use the steps in
   [Return to the earlier version after an update](updater.md#return-to-the-earlier-version-after-an-update)
   and keep the database. After 0.16.0 or later, do not keep it: do
   [steps 1 and 3 of Return to 0.15.0](#return-to-0150) with this release. The updater itself can stay at 0.13.0.
3. Start the bridge, the worker and the executor.

A return to 0.11.0 needs the backup from before 0.12.0. See
[Return to 0.11.0](#return-to-0110). A start of 0.12.0 after 0.13.0 was tested with an empty
database. A return with real data or with the updater was not tested.

## From 0.11.0 to 0.12.0

1. Wait until no request is pending or approved, and the worker or the executor has a
   result for each request. This is a precaution.
2. Read the [changes in 0.12.0](#changes-in-0120).
3. Stop the bridge, the worker and your UniFi executor. Then stop the service and make
   a [backup of the database](database.md#check-for-work-and-make-a-backup). **Without
   this backup, you cannot return to 0.11.0.**
4. Start the new service with the same settings. The first start changes the database
   schema from step 14 to step 15, which adds an index.
5. Start the bridge, the worker and the executor. The bridge, the worker, the
   dispatcher, the node files and the MCP server did not change, so you do not need to
   upgrade them. This mix is [supported](#supported-versions-of-the-components).
6. Do the [checks after the upgrade](#after-the-upgrade).

### Changes in 0.12.0

The changes are in the [UniFi provider](configuration.md#unifi-firewall-approvals).
There is no new setting.

| Change | Action |
| --- | --- |
| Release 0.11.0 does not start with the upgraded database. | Keep the backup until you are sure that you do not [return](#return-to-0110). |
| A new operation, `policy_batch`, changes up to 20 policies of one zone pair with one approval. Each zone pair in `targets` permits it without a new setting. A batch that also changes the order needs `allow_reorder`. | Check that `targets` lists only zone pairs for which you permit a batch. |
| An executor gets a batch only if it names `policy_batch` in `X-UniFi-Executor-Capabilities`. With an executor that does not, you can approve a batch, but nobody can claim it, and it expires. | Upgrade the service first. Then add the support to your executor, and only then send batches. |
| Release 0.11.0 does not know this capability. It refuses (HTTP 400) each work, claim and recovery call that names it, also for other operations. It refuses (HTTP 422) a `policy_batch` request. | Do not add the capability to an executor of a 0.11.0 service. |

New and optional: a requester can list its own UniFi requests with
`GET /v1/unifi/requests`. Release 0.11.0 replies 405. If your TLS frontend permits only
listed methods, permit `GET` on this path.

### Return to 0.11.0

Release 0.11.0 reports that it knows only 14 schema steps, does not start and does not
change the database. Remove `policy_batch` from the capabilities of your executor. Stop
the bridge, the worker, the executor and the service. Then
[restore the backup](database.md#restore-a-backup) from before the upgrade. Read there
first what a restored database does not contain. Start 0.11.0. After 0.16.0 or later, first do
[step 1 of Return to 0.15.0](#return-to-0150) with this release.

A return to 0.10.0 needs the same backup. Then also undo the settings in
[Return to 0.10.0](#return-to-0100). The refusal of 0.10.0 and 0.11.0 to start was
tested with the source of these releases and a test database. A restore after 0.12.0 was not tested.

## From 0.10.0 to 0.11.0

1. Wait until no request is pending or approved, and the worker has a result for
   each request. This is a precaution.
2. Read the [changes in 0.11.0](#changes-in-0110) and correct the settings of the
   service and the worker.
3. Stop the bridge and the worker. Then stop the service and make a
   [backup of the database](database.md#check-for-work-and-make-a-backup). With 0.11.0,
   the schema stays at step 14, so this is a precaution. With a later release, you need
   the backup to return.
4. Start the new service with the corrected settings.
5. Start the bridge and the worker. The service, the worker and the MCP server need
   the new release to get its changes. The behavior of the bridge did not change, and
   the dispatcher and the node files did not change. So you can upgrade the programs
   at different times. A mix of 0.10.0 and 0.11.0 was not run as a test.
6. Do the [checks after the upgrade](#after-the-upgrade).

### Changes in 0.11.0

The service refuses at start some values that 0.10.0 and older accepted:

- `PVE_BROKER_ORIGIN` with a path, a slash at the end, a space, an upper-case
  letter, the default port, an IP address, or `http://` for another host than
  `localhost` or `*.localhost`. `privilege-broker-admin recover start` applies the
  same rule.
- `PVE_BROKER_RP_ID` that is not the host of the origin or a parent domain of it.
- `PVE_BROKER_CERT_SOURCE` with a netmask or an IPv6 zone.
- `PVE_BROKER_MTLS_CLIENTS_JSON` with the same identity twice.
- A [webhook file](configuration.md#operator-notifications) with a URL that is not
  `https://` and not `http://` to a loopback address, or that has user information.
- `PVE_BROKER_ENROLLMENT_ENABLED`, `PVE_BROKER_TRUST_CLIENT_ADDRESS_HEADER`,
  `PVE_BROKER_ADMIN_MANAGEMENT_ENABLED` or `PVE_BROKER_PASSKEY_LEGACY_ALGORITHMS`
  with a value that is not `true`, `false`, `0`, `no`, `off` or empty, for example
  `1` or `yes`. Capital letters and spaces at the start or end do not count. Check
  for `true` with such spaces: 0.10.0 read it as off, and 0.11.0 turns the setting on.

The error names the variable. See [the settings](configuration.md).

| Change | Action |
| --- | --- |
| The service needs `PVE_BROKER_ENROLLMENT_KEY` only while enrollment is on, and then a key of only spaces stops the start. | With enrollment off, you can remove the key. Keep it for as long as you may [return](#return-to-0100). |
| A redirect from the webhook is a failed delivery. | Put the final URL in the webhook file. |
| The service refuses (HTTP 403) a request in which a trust header that it checks occurs more than once: `X-Pve-Broker-Mtls-Identity`, `X-Pve-Broker-Mtls-Source-Ip`, `Origin` or `X-Unifi-Broker-Operator`. | With your own TLS frontend, set the two mTLS headers and `X-Unifi-Broker-Operator` and replace the value of the caller. Pass the `Origin` of the browser once and without a change, never a fixed value. The [nginx example](../examples/frontend/nginx.conf) does this. |
| A stopping worker finishes the operation in progress. | With your own systemd unit, copy `KillMode=mixed` and `TimeoutStopSec=360` from the [sample unit](../examples/worker/privilege-broker-worker.service) and run `systemctl daemon-reload` before the restart. Without them, a stop during an operation can still end with the outcome `unknown`. See [the worker command](configuration.md#worker-command). |
| With two or more nodes, the worker opens and closes a TCP connection to a node before SSH. See [A node that is offline](configuration.md#a-node-that-is-offline). | None. |
| The worker deletes private keys that no request uses and temporary files, when they are at least one day old. The first round is directly after the start. See [Leftover keys and temporary files](configuration.md#leftover-keys-and-temporary-files). | None. |
| A target in `PVE_WORKER_SSH_TARGETS` with a bad port form or without a host stops the worker command at start. `ssh://` targets are not checked at start, neither the form nor the host. | Correct the list. |
| The [container image](configuration.md#container-image) listens on the port of `UVICORN_PORT`. 0.10.0 ignored this variable and listened on port 8940. | If the container has the variable already, remove it. With another port, change the TLS frontend when the new release starts. |
| A panic in a tool no longer ends the [MCP server](configuration.md#mcp-server). | None. |

New and optional:

- [ntfy](configuration.md#ntfy) notifications.
- A [Caddy example](first-installation.md#use-caddy-in-place-of-nginx) for the TLS frontend.
- An [SSH port for each target](configuration.md#ssh-port-of-a-target).
- A [port for the service in the container](configuration.md#container-image).

### Return to 0.10.0

The database schema is step 14 in both releases, so 0.10.0 starts with the database of
0.11.0. You do not need the backup. After 0.12.0 or later, you
[need it](#return-to-0110). A start of 0.10.0 after 0.11.0 was tested with an
empty database. A return with real data was not tested. Stop the bridge, the worker and
the service, undo these settings and start 0.10.0:

- Set `PVE_BROKER_ENROLLMENT_KEY`, also with enrollment off. 0.10.0 does not start
  without it.
- The 0.10.0 image ignores `UVICORN_PORT` and listens on port 8940. Change the TLS
  frontend back to this port.
- 0.10.0 does not take a port out of a worker target. It gives the whole entry to
  `ssh`, with the port of `PVE_WORKER_SSH_PORT`. Remove the port and the brackets
  from each entry without `ssh://`. All nodes must then accept SSH on this one port.
  `ssh://` entries stay as they are: in both releases, `PVE_WORKER_SSH_PORT` replaces
  their port.
- 0.10.0 ignores `PVE_BROKER_NOTIFY_BACKEND` and `PVE_BROKER_NOTIFY_TOKEN_FILE`, and
  sends the Discord format without a token to the URL in the webhook file. With ntfy or
  Apprise, put a Discord webhook URL in the file or remove
  `PVE_BROKER_NOTIFY_WEBHOOK_FILE`.

## From 0.9.0 to 0.10.0

1. Wait until no request is pending or approved, and the worker has a result for
   each request. This is a precaution.
2. Read the [changes in 0.10.0](#changes-in-0100).
3. Make sure that the directory of the database has no file with the name `closed`
   or `closed-by-updater`. With such a file, the new service
   [refuses the calls](configuration.md#closed-state).
4. Stop the bridge and the worker. Then stop the service and make a
   [backup of the database](database.md#upgrade). **Without this backup, you cannot
   return to 0.9.0.**
5. Start the new service with the same settings. The first start changes the
   database schema from step 8 to step 14.
6. Start the bridge and the worker. The behavior of the bridge, the worker and the
   dispatcher did not change. In the MCP server, only a comment changed. So you
   can upgrade them later. A mix of 0.9.0 and 0.10.0 was not run as a test.
7. Do the [checks after the upgrade](#after-the-upgrade).

### Changes in 0.10.0

| Change | Action |
| --- | --- |
| Release 0.9.0 does not start with the upgraded database. | Keep the backup until you are sure that you do not [return](#return-to-090). |
| The passkeys and the operator sessions of 0.9.0 stay valid. A first enrollment that was open during the upgrade cannot be completed. | If no passkey is enrolled yet, start the enrollment again. |
| The [maintenance task](configuration.md#maintenance) [stores the expiry](configuration.md#stored-expiry) of PVE and UniFi requests. An approval that nobody picked up gets the event `approval_not_picked_up` or `unifi_approval_not_picked_up`, and no longer `request_expired` for PVE. A pending UniFi request that expired now gets `unifi_request_expired`. The first start also stores the expiry of requests that ended before it, with at most one `request_expired` event for all of them. | If you count `request_expired`, count the new events too. |
| The [sample alerts](configuration.md#alerts) have three new rules: `PrivilegeBrokerApprovalNotPickedUp`, `PrivilegeBrokerUnknownOutcome` and `PrivilegeBrokerMaintenanceDoesNotRun`. | If you use the sample rules, load the new file. |
| The broker stores the [unknown outcomes](configuration.md#unknown-outcomes) of PVE and UniFi operations, and the console shows them. The first start also opens the old cases, without an event. The UniFi retention no longer deletes a request with the result `uncertain` before an operator marks it as checked. | Check the open cases in the console after the upgrade, and mark them as checked. |
| If the [webhook](configuration.md#operator-notifications) is set, its destination also gets a [notice of each identity change](configuration.md#notices-of-identity-changes). There is no setting for the notices alone. | Tell the persons who read this destination. |
| The page for a registration link is new. A [recovery on the host](database.md#recover-an-admin) needs it, also with the Security page off. | If your TLS frontend permits only listed paths, permit `/v1/broker/register` and the paths below `/v1/broker/registrations/` for operators. Let the `Origin` header through. |
| A new passkey has [other algorithms and checks](configuration.md#enrollment-and-approval): ML-DSA comes first, and the broker refuses a key that does not match its algorithm, or an RSA key below 2048 bits. The first enrollment stays one step, without a confirmation. A present passkey continues to work. | None. |
| For your own code: the `verify` method of a `registration_verifier` gets the permitted algorithms as a third argument. `PasskeyStore` no longer has `begin_enrollment`, `get_pending_enrollment` and `complete_enrollment`. | Change code that passes its own verifier to `create_broker_app`, or that calls these methods. |

New and optional. Each new setting is off without a value:

- The [Security page](configuration.md#security-page-security), with
  `PVE_BROKER_ADMIN_MANAGEMENT_ENABLED` and `PVE_BROKER_PASSKEY_LEGACY_ALGORITHMS`.
  Read [before you enable it](configuration.md#before-you-enable-it). If your TLS
  frontend permits only listed paths, permit the paths of the page for operators. The
  [list of the HTTP API](architecture.md#supported-interfaces) has them.
- [`privilege-broker-admin`](database.md#show-the-admins-revoke-a-passkey-and-end-sessions)
  lists and revokes passkeys, ends sessions and [recovers an admin](database.md#recover-an-admin).
- [`privilege-broker-state`](database.md#check-for-work-and-make-a-backup) finds work
  in progress, makes a backup and checks that the service is ready.
- [`privilege-broker-audit verify`](configuration.md#compare-the-files-with-the-database)
  compares the exported audit files with the database.
- [`privilege-broker-updater check`](architecture.md#implemented-source-boundary)
  reports an approved newer release and changes nothing.
- `PVE_BROKER_REQUEST_RETENTION_SECONDS` permits the deletion of
  [old PVE requests](configuration.md#retention-of-pve-requests).
- `PVE_BROKER_AUDIT_RETENTION_SECONDS` permits the deletion of
  [old audit rows](configuration.md#audit-retention).
- A file can [close the service](configuration.md#closed-state).

### Return to 0.9.0

Release 0.9.0 reports that it knows only 8 schema steps, does not start and does not
change the database. Stop the bridge, the worker and the service. Then
[restore the backup](database.md#restore-a-backup) from before the upgrade. Read there
first what a restored database does not contain: for example, a passkey that you
revoked after the backup is active again. Release 0.9.0 has no
`privilege-broker-admin`, so run the commands of those steps with the 0.10.0 image or
installation. Then start 0.9.0.

Release 0.9.0 ignores the files `closed` and `closed-by-updater`. If the service must
stay closed, do not start it. The Security page, the other new commands and the new
settings do not exist in 0.9.0.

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

The [closed state](configuration.md#closed-state) does not exist in 0.8.0: it ignores
the files `closed` and `closed-by-updater`. If the service must stay closed, do not
start it.

## From 0.7.0 to 0.8.0

Follow the steps first, then read the
[changes that need an action](#changes-that-need-an-action). All of this section also
applies to an upgrade from 0.7.0 to a later release: use its files, and read also the
changes of each release up to it.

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

If the versions are different for some time, this can occur. A newer component with an
older service is [not supported](#supported-versions-of-the-components).

| Mix | Effect |
| --- | --- |
| New service, 0.7.0 bridge and worker | Requests work. The worker sends no report, so `execution_state` stays `awaiting_report` after the pickup. When the reply to a create call is lost, the 0.7.0 bridge reports an error, but the request stays in the service. The operator can approve it, but no worker runs it, and it expires. |
| 0.7.0 service, new bridge | The service ignores the `Idempotency-Key`. When a reply is lost, the bridge repeats the call, and this can make a second request. The worker runs only the second one. |
| 0.7.0 service, new worker | Operations work. The worker [keeps its reports](configuration.md#agent-bridge-and-worker) and sends them after the upgrade, until one day after the deadline of the request. Until then, `HTTP 404` for a report in the log of the worker is normal. |

### After the upgrade

1. `GET /health` replies `{"status":"ok"}`. This shows only that the process runs.
2. If you set the [monitoring token](configuration.md#readiness), `GET /ready` on the
   loopback port replies with status 200. Without the token, it replies 404.
3. Open the console at `/`. The passkeys stay valid. An operator session
   of 0.7.0 stays valid in 0.8.0. A session from before 0.9.0 is not valid in 0.9.0 or
   later.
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
0.7.0 starts with the database of 0.8.0 to 0.18.0, so you do not need the backup. After
the return:

- `execution_state` is always `not_executed` again, and the reports are not visible.
- A repeated create call makes a second request.
- `/ready`, `/metrics` and the commands for the worker, the bridge and the audit export
  do not exist.
- A [hold](configuration.md#hold-after-an-approval) does not exist, so an approval on hold
  can be picked up at once.
- The [closed state](configuration.md#closed-state) does not exist. If the service
  must stay closed, do not start 0.7.0.
- The passkeys and the operator sessions stay valid. The next start of 0.9.0 or later
  does not accept a session that 0.7.0 started.
- The service starts without notifications when the webhook file is not usable.
- `policy_batch` does not exist. A batch request stays in the database. In a test,
  0.7.0 could not show its approval page and refused the approval.
