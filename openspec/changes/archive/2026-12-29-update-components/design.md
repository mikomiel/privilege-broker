## Context

One Python package has the worker, the bridge, the dispatcher and the updater. The MCP server is one Go binary. The guides install the package in `/usr/local/lib/privilege-broker`, and the sample unit and wrappers name programs in its `bin` directory. Phase 2 of [issue #327](https://github.com/mikomiel/privilege-broker/issues/327) adds the rule which versions work together to [`docs/upgrading.md`](../../../../docs/upgrading.md): the broker first, and it works with components of the previous minor release. This design needs that rule. An older bridge also refuses the version field of a newer MCP server, and the server then repeats the frame without it.

## Decisions

### 1. The person at the terminal is the consent

`upgrade X.Y.Z` runs on the host whose components change. It needs root and a terminal, shows both versions and the link to the release notes, and asks. It has no consent file and no timer: the command that a person confirms is also the command that does the update.

The approval service has a consent file because a timer does its update later, in a closed trial. The components need no such time. A second consent format would be one more file that can permit code, without a use.

So a release needs one confirmation on each host. A consent that reaches several hosts needs a trusted channel between them, which does not exist. The passkey consent of phase 4 can give one.

The terminal check prevents an accident. Root on the host is the trust boundary, as for `approve`.

### 2. One directory for each version

```text
/usr/local/lib/privilege-broker                  link to one of the versions
/usr/local/lib/privilege-broker-releases/X.Y.Z   one Python environment, with the MCP server in bin/
```

The path that the units, wrappers, sudo rules and SSH files name stays the same, so no file of the deployer changes. Each environment is built at its final path and never moved, because its programs contain that path. A program that started before the switch therefore continues with the files of its own version.

The switch replaces the link with `rename`, which is atomic. A new process gets one version completely. The updater keeps the running and the earlier version, and removes older ones after a success. After a failure it removes the version that this run built, so that a `return` cannot find it. That version stays if it is current, if it is the only one, or if an exchange record is left.

A present installation has a real directory at the link path. `upgrade` refuses it and prints the steps of the guide: stop the worker, rename the directory, run `upgrade`, and start the worker. The renamed directory is not a version to which `return` can go; the guide says how to use it again.

### 3. Verified files

The files come from the public GitHub release and need no login:

| File | Content |
|---|---|
| `privilege-broker-wheels_X.Y.Z_linux_ARCH.zip` | The package and its dependencies, for each supported Python version |
| `privilege-broker-mcp_X.Y.Z_linux_ARCH.tar.gz` | The present MCP server file |
| `privilege_broker-X.Y.Z-py3-none-any.whl` | The present package, for `self-upgrade` |

`cosign verify-blob-attestation` checks each file with the identity of the release workflow for exactly `vX.Y.Z`, before the updater opens the file. GitHub gives the attestation of a file by its checksum. That reply is not trusted: it can also contain a statement of another type, so each candidate must pass the check of `cosign`, and one valid SLSA provenance is necessary.

Only then does the updater read the archive. It accepts only regular files with a plain name and the expected suffix, and writes them itself in a new directory that only root can read. pip installs exactly `privilege-broker==X.Y.Z` from that directory, without an index, a source build or a configuration file of the host.

**A host without internet access.** `--from DIRECTORY` reads the same files and their attestations from a directory that a person copied to the host. The updater copies them to its own directory, which only root can read, and verifies and uses only the copies. So another account that can write to the source cannot change a file after the check.

The trusted root of Sigstore decides which signatures are valid, so it is not a part of the copied files. The updater reads it only from `/etc/privilege-broker/sigstore-root.json`. The file and its directories must belong to root, must not be writable by others and must not be links. With `--from` and without this file, the updater refuses. It never takes a trusted root from `DIRECTORY` and names one that is there. A person installs the file once, from a trusted machine, with the same care as `cosign` itself. The variables that change the trust root of `cosign` stay removed, as in the present updater. No option turns the checks off.

### 4. A check before the switch

The new version checks the host before anything changes:

- `privilege-broker-worker --check` reads its settings and opens its key, certificate, CA and known-hosts files with the same code as the start. It checks that the state directory exists and is usable, but creates nothing and does not take the lock, because the current worker holds it. It contacts nobody and takes no request.
- `privilege-broker-dispatcher --check` reads the policy and the lease key and opens the claim database read only. It tests the schema in a copy in memory. SQLite can leave its `-wal` and `-shm` files, as in a start. A missing database passes when its directory is usable, because a node without a first lease has none. The check does not create it, makes no claim and runs no container command.
- The new MCP server prints its version.

The updater runs the first two as the account and with the settings that the unit or the wrapper gives, and requires their line `check passed`. If it cannot find these out, it says that the check did not run, and does not guess. A failed check ends the update with no change of the running version.

The worker check runs in a transient unit without a terminal. It repeats the account, the groups and the environment files of the loaded unit. With an inline value, a credential or another view of the file system in the unit, the check does not run, and the person sees this before the question. For a stopped worker, the unit also repeats `StateDirectory`, because systemd makes this directory only at a start. For a running worker it does not: the directory exists, and systemd could change its owner. The working directory has no effect on the result, because the worker accepts only absolute paths.

### 5. The worker

A host has a worker when the unit `privilege-broker-worker.service`, or the unit that `--worker-unit` names, is loaded. The updater stops it, switches the link and starts it. A stopping worker finishes the operation in progress and stores its result, so the updater waits as long as the unit permits. If the unit does not end in that time or is killed by systemd, the update ends without a switch, and the updater starts the worker again.

The new version works when the same process runs for 30 seconds after the start. If not, the updater switches the link back, starts the earlier version and reports a failure. This proves that the worker starts, not that it reaches the broker. The updater says so, and the check of phase 4 closes this gap with the version that the broker shows for the worker.

A worker that was stopped before the update stays stopped. Then there is no trial, and the updater says so.

`upgrade` refuses these cases before a change:

- A unit whose `ExecStart` does not start a program through the link. The trial would watch code that did not change.
- A worker between "stopped" and "runs", for example between two automatic starts. As stopped, systemd could start it during the exchange. As running, the earlier version would fail its check after a return, and nobody could tell which version is at fault.
- A running worker with `CollectMode=inactive-or-failed`. systemd forgets a failed stop of such a unit at once, so a killed worker looks like a clean stop.
- The first version while the worker runs. There is no earlier version to go back to, so the worker must be stopped, and the first version has no record and no trial.

**The exchange record.** Each exchange has a small file next to the version directories, also on a node and for a stopped worker. It names the earlier version, the new version, the unit of the worker and whether the worker ran. The order is:

1. Write the record and make it durable, as the present updater does for its state.
2. Stop the worker, if it ran.
3. Replace the link and make it durable.
4. Start the worker, if it ran, and do the trial.
5. Remove the record. Only this step accepts the new version.

The next `upgrade` or `return` that finds a record does a return first, and nothing else before it. A return has the same steps in each case, after a failed trial or after an interruption: stop the worker if it runs, with the time to finish its operation, set the link to the earlier version, start the worker if the record says that it ran, check that this process stays active, and only then remove the record. The stop is necessary because a running process keeps its version when the link changes. Each step can run again, so an interrupted return starts again from its first step. If the worker does not stop, the record stays and the updater reports that a person must act.

`upgrade` to the current version without a record changes nothing and says so.

### 6. The bridge and the MCP server

The bridge starts for each call, so the next call uses the new version. A running MCP server continues with its version until the MCP client starts it again. The version rule permits this mix, and the updater tells the person.

The updater installs the MCP server when an installed version has it or with `--with-mcp-server`. A node does not need it.

### 7. The dispatcher and the used leases

The dispatcher starts for each SSH session, so a node needs no stop. Both versions use the same claim database during the switch, so a lease still runs at most once.

The updater never copies, moves, restores or removes the claim database, also not in a return. An older copy does not know the leases that were used after it, and could permit one again. So a release may only add to the database, and the dispatcher of the previous minor release must work with the result. A test runs both versions with one database, in both directions, and sends a used lease again.

### 8. The updater

`self-upgrade X.Y.Z` is a separate command, with the same layout at `/usr/local/lib/privilege-broker-updater`. The installed updater verifies the new one and builds its directory. The new one must print its version before the link changes. It never runs in the same call as an update of the service or of the components, and it refuses while an update of the service is not complete or another updater runs.

**First use.** The present updater has a real directory at its path, and its programs stop working when that directory gets another name. So it cannot do this step itself, and `self-upgrade` refuses it before any change. A person installs the first version with this layout by hand, as every updater until now: verify the wheel, build the environment in its version directory, and check that it prints its version, all while the present updater stays complete. Then stop the timer, make sure that no update runs or is incomplete, rename the old directory, create the link, run `doctor` and start the timer. If a step fails, remove the link and give the old directory its name again, which makes its programs work again. The guide for a new installation uses the version directory from the start.

### 9. Only forward, and an explicit return

`upgrade` refuses a version older than the current one. `return` needs root and a terminal, asks, and goes to the one other version that is installed, with the steps of part 5. It needs no network and no broker. Both versions stay installed, so a second `return` goes forward again. Without another version, or with more than one, it refuses.

The other version first checks the settings, as in part 4. A failed check refuses the return, because a failed trial of a return has no automatic way back. The message then names the reason and the manual way, so the check cannot lock a person in. When the check runs, a version without `--check` is refused with its own message.

## Failure and recovery

| Failure | Result |
|---|---|
| Wrong attestation, no network, full disk, failed pip | The current version did not stop. The incomplete directory is removed at the next run |
| Failed check of the new version | The current version did not stop |
| The worker does not stop in time | No switch. The worker starts again |
| The new worker does not stay active | Automatic return |
| The earlier worker does not start either | The link names the earlier version, and the updater reports that a person must act |
| The host stops, or the updater ends in the middle, for example with its terminal | The link names one complete version. The next `upgrade` or `return` goes back to the earlier version and starts the worker |

The link says which version is current, and a directory counts as installed only when it is complete. The record of part 5 exists only during an exchange. The updater ignores a hang-up of the terminal from the stop to the result, so a closed terminal does not interrupt the exchange.

The manual way stays: a person can build an environment from the verified wheel and change the link, without the updater and the broker.

## Checked facts

Checked on 2026-12-27 with `cosign` 3.1.7 and the public files of 0.12.0:

- The attestation of the wheel is available without a login. GitHub returned two statements. `cosign` accepts the provenance of the workflow and refuses the other one.
- The identity of 0.11.0 and a changed file are refused.
- With a saved trusted root, the check works without a network. Without it, the check fails.
- A Python program that started through the link before a switch loads its later modules from its own version.

## Risks

- **`cosign` on each host.** It is a large program, also on a node. Without it the host must trust a check that ran somewhere else, so it stays.
- **Two versions use more disk space.** The updater checks the free space first.
- **The API of GitHub limits calls without a login.** One update needs at most three. `--from` works without it.

## Answered question

**How the updater finds the account and settings of the dispatcher check.** Decided: the wrapper gets no argument, because through it the check would run the current version, and an SSH client must have no way to a new option. The updater reads the wrapper, which only root can write. It runs the same command with the path of the new version and `--check`, as the dispatcher account. If the path of the program is not in the wrapper exactly once, as a command of a `sh` or `bash` script, the check does not run, and the person sees this before the question.

The names of the wrapper and of the account are fixed, because the certificates of the broker contain them. So the commands have no options for them. A transient unit gets the changed text as an argument of the shell that the wrapper names. A file with this text could stay after a kill. The updater refuses a wrapper that another account can change, and one that, apart from the program and comment lines, names a path in the directory of a version. An update changes and removes these directories, so nothing else, for example the claim database, can be there.
