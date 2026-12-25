## Context

The design is for one person with one broker host. The service runs from the public image under systemd and Podman, on loopback behind a TLS frontend on the same host.

These facts were checked in the source at `1907d88c`, or measured on 2026-12-24 with the public images 0.6.0 and 0.7.0, Podman 5.4.2 and cosign 3.1.7:

- `cosign verify-attestation` with the type `slsaprovenance1` verified the image 0.7.0 by its digest without a GitHub account, a token or a registry login, with an empty home directory. It gets the attestation from the registry and the trust root from the public Sigstore service. It took about 4 seconds the first time and 3 seconds later.
- It refused the same image with another tag, a branch, another workflow, another repository or another issuer as the expected identity. It also refused the image 0.6.0 with the identity of 0.7.0. The digest and the version are thus bound together by the signature.
- `gh attestation verify` 2.108.0 stops without a login, also with `--bundle-from-oci`. It works without a login only with a bundle file that something else downloads.
- The image has its version in the label `org.opencontainers.image.version`. Podman keeps the digest of the release and the digest of the platform for a pulled image.
- A local tag can move from one image to another. A Quadlet file with `Image=localhost/privilege-broker:current` and `Pull=never` gives a unit that starts the image of that tag.
- A copy that Python makes through SQLite contains the changes that are only in the `-wal` file. A command in a container can write it to its standard output, and Podman returns the exit status of that command.
- `/health` always gives the same reply. `/ready` proves a real commit and a usable key, and needs the monitoring token.
- The deadlines of the work are short: a decision has 300 seconds, a PVE pickup at most the lease of 300 seconds, a UniFi pickup 90 seconds, and a UniFi grant 90 seconds after the claim. The stored status can be out of date, so only the deadline counts.
- The worker tries each call again after a 503, and sends its report for a day.
- At start, the service runs the missing schema steps and the UniFi retention. It sends nothing.

## Decisions

### 1. One program with two commands

`privilege-broker-updater` is a module of the wheel, which a release already publishes with checksums and an attestation. It imports only the Python standard library, so the guide installs the checked wheel without its dependencies in an environment that belongs to root. It calls `podman`, `systemctl` and `cosign` with fixed arguments, a time limit for each call and without a shell. It runs as root, because it controls the service.

| Option | Meaning |
| --- | --- |
| `--pin FILE` | The file with the approved image |
| `--container NAME` | The container of the service |
| `--service UNIT` | Only for `apply`: the systemd unit of the service |
| `--database FILE` | Only for `apply`: the database, as a path on the host |

There is no configuration file. The image name, the workflow, the token issuer and the path `/usr/local/bin/cosign` are constants in the program, not options. An option for them would be a way to turn the check off.

| Status | Meaning |
| --- | --- |
| 0 | The approved version runs |
| 3 | An approved update waits: `check` found one, or `apply` found work in progress |
| 1 | Anything else, for `apply` also a service that a person closed. The message names the step |

A failed unit is the only alarm that the product gives. The sample unit accepts status 3 as success and has a time limit for the whole run, so a program that hangs also ends as a failure. The deployer connects its own alert to the unit.

The sample timer starts the program 2 minutes after the start of the host and then every 15 minutes. To pause updates, a person or a deployment tool stops the timer. To limit updates to some hours, or to have time between the consent and the update, the deployer changes the timer, for example to one run each night. The program needs no setting for these.

### 2. Consent

One function returns the approved release: a version and a digest. Today it reads the file of `--pin`. It has one line:

```text
ghcr.io/mikomiel/privilege-broker:X.Y.Z@sha256:DIGEST
```

- Any other content is refused, for example another image name, a missing digest or a second line.
- The file must belong to root, and no other account may have write permission.
- The version must be higher than the running one. The same version is no work when the digest is one of the digests of the running image. The same version with another digest and a lower version are refused.

The program does not know how the line gets into the file. A person can write it, a deployment tool can install it, or an earlier command in the unit can fetch it. The program thus needs no forge, no token and no network protocol for the consent.

**Everyone who can change this file, or the source from which it comes, gives the consent.** The guide says this first. Use `apply` only if only a person can change that source. If an automatic merge or an agent can change it, use only `check`.

With issue #141, a second function returns the same two values from an approval that the updater verified with passkeys that are pinned on the host. The nonce, the claim and the expiry of that approval belong to that change. Until then there is no interface, no registry and no option for a source, because only one exists.

### 3. Attestation

The program runs `cosign verify-attestation` with the type `slsaprovenance1` for the image with the digest. The certificate must have exactly this identity, with the version from the consent, and the issuer of GitHub Actions:

```text
https://github.com/mikomiel/privilege-broker/.github/workflows/release.yml@refs/tags/vX.Y.Z
```

- There is no option that skips the check. `cosign` gets only the home directory and the proxy settings from the environment, because it has variables that change its trust root. If the registry or the trust root does not answer, the update does not start.
- The deployer installs `cosign` with a pinned version and checksum. The guide names the version that the tests use.
- Podman then pulls the image by the same digest, and compares the content with it.

### 4. Which image runs

The service definition always names `localhost/privilege-broker:current` and never pulls. To change the version, the program moves this tag and restarts the service. It changes no file of the service definition and does not reload systemd.

A deployment tool that writes the service definition again thus cannot bring back an older version, and needs no agreement with the updater. The price is that the definition no longer shows the version. `check` prints it.

`apply` refuses to start when the running container does not have the image of this tag. The tag `localhost/privilege-broker:previous` keeps the earlier image for a manual return. An image before that is removed after the acceptance.

### 5. Commands in the image

`privilege-broker-state` is in the same package as the tables, so each release brings the commands for its own schema.

| Command | Result |
| --- | --- |
| `in-progress --database FILE` | Status 3 while something has a deadline that is not over, else 0 |
| `backup --database FILE` | Makes a copy through SQLite, checks its integrity and writes it to the standard output. Status 0 only for a complete copy |
| `ready` | Calls `/ready` on loopback with the token from the file that the settings of the service name. Status 0 only for a 200. With `--closed`, a call of `/health` must also get the refusal of the closed state |

- In progress is a pending request, an approval that nobody picked up yet, or a UniFi grant without a result, each only until its deadline. Each case ends within minutes without help. An old claim without a result does not count, because the update does not change it.
- The first two commands run in a new container of the earlier image, with the user of the image. It has only the database directory, no network, no capabilities and a read-only root. The program removes it by name after the time limit.
- `ready` runs in the container of the service. The program uses only the exit status of `in-progress` and `ready`, and limits the size of the backup.
- The program never opens the database file with root rights. The service account can write in that directory, so a changed file there must not reach a parser that runs as root.

The backup is in the product and not a script of the deployer. The image then has it, each deployer gets the same tested command, and the guide for a manual upgrade can use it too. The updater needs no other file on the host.

### 6. Closed state

While a file with the name `closed` or `closed-by-updater` is in the directory of the database, the service answers every call with 503 and a refusal code. Only `/ready` and `/metrics`, with their token, answer as usual. The service looks for the files on each call. Every result except "no such file" counts as closed.

This replaces a stop of the TLS frontend:

- It works with each frontend, and other sites of the frontend stay available.
- It stays after a restart of the host. A stopped frontend starts again by itself and would open a version on trial.
- The service runs with its real unit, settings, files and network, so the trial tests what will run.

`closed` is for a person. The updater never creates or removes it. If it exists at the start of a run, `apply` starts no update and returns status 1. A closed service is thus never silent where the timer runs `apply`. If a person creates it during an update, the service stays closed after the update.

`closed-by-updater` is for the updater. Nobody else creates or removes it.

### 7. Exchange

The program holds a lock on its state directory, `/var/lib/privilege-broker-updater`. The directory belongs to root and is not visible in the container. It has the state file and the cache of `cosign`: `apply` gives it to its tools as the home directory, because a systemd unit has none. The backup is next to the database with the name `update-backup`, belongs to root and has the mode `0600`.

Each file is written with a fixed temporary name, synced and renamed. Each change in both directories is on the disk before the next step starts, so a loss of power cannot change the order of the steps. Podman does not promise this for a tag. The program therefore syncs the file system of the image storage after it moves a tag, with `sync -f`, and the state has the ID of the image that must run.

The state has one phase: `idle`, `open` or `trial`. It also has the image that must run in the phase `open`, the earlier image, the SHA-256 and the inode number of the backup, the last digest that was tried without success, and the path of the database. An unfinished update with another `--database` is refused without a change, because the closed file and the backup are not in that directory. Without a state file, the phase is `idle`. A state file that cannot be read is status 1 without a change.

| # | Step | If it fails |
| --- | --- | --- |
| 1 | Remove the helper container and the temporary files of an earlier run. Then complete an unfinished update: phase `open` goes to Open, phase `trial` goes to Return. Without one, refuse to continue if `closed` or `closed-by-updater` exists. Also refuse if `--database` is not the file that `PVE_BROKER_DATABASE` names in the running container, through its mounts | Status 1 |
| 2 | Consent and attestation, as in `check`. Refuse the digest of the last attempt without success, unless the person gives `--retry` | No change, status 1 |
| 3 | Pull the image. Check that both images have `privilege-broker-state`, and that `ready` succeeds now | No change, status 1 |
| 4 | Check the free space for the backup. Then `in-progress` | No change; status 3 for work in progress, else 1 |
| 5 | Phase `open` with the image that runs now, and the new digest as an attempt without success | No change, status 1 |
| 6 | Create `closed-by-updater`. `ready --closed`: the running service refuses calls. Stop the service | Open |
| 7 | When no container of the service exists: `backup` | Open |
| 8 | Tag the earlier image as `previous`. Refuse to continue if `closed-by-updater` is missing, because the service can then have decisions that are not in the backup. Phase `trial` | Open |
| 9 | Move the tag `current` to the new image, sync, start the service | Return |
| 10 | Within 5 minutes, `ready --closed` succeeds for 30 seconds without a break, in one container with the new image. A version that is ready but open ends the trial at once | Return |
| 11 | Phase `open` with the new image, and no attempt without success | Stop here. The next run returns |
| 12 | Open | The next run repeats it |

**Open** starts only when the phase `open` is on the disk. It gives access to the image that the state names:

1. Move the tag `current` to this image, and sync. If the container has another image, stop the service.
2. Clear the start limit of the unit, start the service, and check that a container with this image runs.
3. Remove `closed-by-updater`.
4. Write `idle`.
5. Call `ready` for a limited time. Without a success, end with status 1, but change nothing.

If 1 or 2 fails, the service stays closed and the phase stays `open`. The run ends with status 1, and the next run repeats it.

**Return** starts only when the phase `trial` is on the disk:

1. Stop the service, and check that no container of it exists.
2. If `closed-by-updater` is missing, somebody opened the service and it can have new decisions. Do not use the backup. Write the phase `open` with the image that `current` names now, go to Open and end with status 1. The message says that a person must decide about this version.
3. Check that the earlier image exists. Move the tag `current` to it, and sync.
4. Compare the backup with its SHA-256. Check again that no container of the service exists. Remove the `-wal`, `-shm` and `-journal` files, and sync the directory. Give the backup the owner of the database, sync it and rename it to the name of the database.
5. Write the phase `open` with the earlier image, go to Open and end with status 1.

If step 4 gets "no such file" for the backup, the return continues with step 5 only if the database has the inode number of the backup. A rename keeps this number, so an earlier run already renamed the backup. With another number, the backup is lost, and step 4 fails. The tag moves before the database, so the failed version cannot start on the restored database after a restart of the host.

If 1, 3 or 4 fails, or the phase cannot be written, the phase stays `trial` and the service stays closed. The next run does the return again. If the backup is damaged or lost, or the earlier image is missing, only a person can continue. The guide has both ways: accept the present database, or restore another backup.

Each digest gets one attempt. After an attempt without success, each run returns status 1 until the consent names another digest or a person gives `--retry`. The program writes this before it closes the service, so the timer cannot stop the service again and again, also when the attempt was interrupted.

The unit has a time limit for the whole run. When a run hangs, systemd ends it, the unit fails, and the next run completes the update. Until then the service can stay closed, at most until the timer fires.

**Full disk.** Step 4 of the table needs free space for a copy of the database with its `-wal` file, and 16 MiB more, in the directory of the database, and 16 MiB in the state directory. Without it, the service does not stop. If the disk becomes full in step 7 in spite of this, the incomplete copy is removed, and the earlier version opens with its unchanged database. A return copies no data. It only renames the backup, so it needs no more space than the files that exist, except for the small state file. If that cannot be written, the service stays closed, the unit fails, and a later run succeeds when there is space.

| Stop or restart of the host | What runs until the next run of the program | Then |
| --- | --- | --- |
| In 1 to 4 | The earlier version, open | A new attempt |
| In 5 to 8 | The earlier version, open or closed | Open; no data was changed |
| In 9, 10 or a return | The earlier or the new version, closed | Return |
| In 11 or 12 | The earlier or the new version, closed or open | Return or Open, as the phase on the disk says |

### 8. Why no decision is lost

- The service refuses calls before it stops, and the backup is made after it stopped. No call can thus write later than the backup.
- From the backup until the phase `open`, the service is stopped or closed. It takes no decision, sign-in, pickup or report. `ready --closed` tests this for both versions, and also shows that the option `--database` names the directory that the service uses.
- A return uses the backup only in the phase `trial`, after the service stopped, and only if `closed-by-updater` still exists. The phase becomes `open` before this file is removed. A later run thus never puts back a backup over new decisions.
- Nothing can use an approval between the backup and the opening, so the restored database gives no authority a second time.
- The database is never missing. At each moment, its name leads to the database of the trial or to the complete backup.

One case remains. The service account can remove `closed-by-updater`, because it owns the directory. If it does this in the trial, the new version is open before the trial ends. The program then keeps the decisions and reports it. If the file is also created again before the program looks, a return loses the decisions from that time. Only the service itself or root can do this, and a compromised service can change its database without this too.

The return always restores the database, also when the schema is the same. There is then only one path to test, and the updater needs no schema number. What is lost are rows that the maintenance of the new version wrote. The earlier version writes them again.

The check for work in progress is a courtesy to the people who wait, not a part of this protection. A request that arrives after the check can expire while the service is closed. Nothing runs without approval, and the requester makes a new request.

After the acceptance, the program never restores a backup. The file `update-backup` stays until the next update for a person. `docs/database.md` says why its use is dangerous and how a person does it.

The program opens the directory of the database once and does not follow links. Before step 1, it refuses a database that is missing, is not a regular file or belongs to root. The units of the service and of the updater name this directory in `RequiresMountsFor=`. Without this, a service whose disk is not mounted can start with a new and empty database, and without the file that closes it.

## Threat model

The container holds the lease key, the SSH certificate key and the UniFi token. A bad image can thus approve operations without a passkey. The updater decides which image gets these files.

| Attacker controls | Can do | Cannot do |
| --- | --- | --- |
| The source of the consent | Choose a newer real release and the time of the update. Stop updates | Run its own code, or go back to an older release |
| The GitHub account or the release workflow | Publish a bad release with a correct attestation | Install it without a consent for its digest. But a person can take it for a normal release |
| Both | Run its own code on the broker | - |
| The registry or the network | Stop updates | Change an image |
| The running service | Delay updates, or cause a return or a closed service, through `closed-by-updater` and false answers. Give a false backup, which only a return would use. Leave its own passkeys and sessions in the database, which an update does not remove | Choose the image, change the updater, its state or the consent, or let root read a database |
| A program on an agent host | Delay updates with new requests | Start or approve an update, unless it can change the source of the consent |
| Root on the broker host | Everything | - |

Compared with an update by hand, the program always checks the attestation and always has a backup. But the person no longer looks at the host at the time of the update. If the source of the consent and the release are both compromised, nothing stops the update. The passkey approval of issue #141 closes this gap for the source of the consent.

Root starts commands in the container of the service, and new containers with its data. A defect in the container runtime or the kernel is thus a remaining risk, as it already is for the service itself. An update does not repair a compromised broker.

An attestation says which workflow built the image. It does not say that the code is good.

`cosign` and the updater run as root and are trusted. A person installs both with a pinned checksum. The updater never replaces itself, so a bad release of the service cannot change the program that checks the next release.

## Risks

- **The service is not available during the exchange,** usually for less than 2 minutes, and until the next run after a stop. Requests are refused, not lost.
- **Somebody starts the service during a return.** The program checks that no container exists, but a start in the moment between this check and the rename can damage the restored database. The guide says to stop the timer and to wait for its run before a manual start.
- **A return fails too.** The service stays closed or stopped, and the unit fails. The guide has the manual steps, which need neither the broker nor the updater. They start with a stop of the timer and end with the removal of the state file.
- **A new version does not respect the closed state.** If it is ready, it is open only for the seconds until `ready` succeeds and `ready --closed` fails. If it answers calls but never becomes ready, the updater cannot see that it is open, and it stays open until the end of the trial, about 5 minutes. A return loses what it accepted in that time. A test of the image checks the closed state before each release.
- **A version works in the trial and fails later.** The person decides. A newer release is the best answer. Before a manual return, the person stops the timer or removes the consent, because the next run would install the same version again.
- **`cosign` is large,** about 148 MB, and its options can change. The version is pinned, and a test runs it against a real release.
- **A busy broker never updates.** The status stays 3. The guide says how a person finds the cause.

## Alternatives

- **`podman auto-update`.** It follows a tag of the registry, so the owner of the registry decides. It makes no backup of the database.
- **`gh` in place of `cosign`.** Smaller, but it needs a login, or a second program part that downloads the bundle.
- **The Python library of Sigstore.** It adds many dependencies to a program that runs as root.
- **Stop the TLS frontend.** See decision 6.
- **Change the digest in the service definition.** Two programs then write one file, and a deployment tool can bring back an old version. A temporary override needs an extra unit that runs before the service at each start of the host.
- **A trial with a copy of the database.** The service could stay open for longer, but the real start on the real database is still a second trial.
- **Fetch the consent in the program.** It adds a token, a protocol and an address. One command in the unit does the same.
- **Restore only after a schema change.** It adds a second path and a number that both programs must know.

## Order and rollback

1. The closed state and `privilege-broker-state` in the image.
2. `check`, which works with each release that has the version label.
3. `apply`, which needs a running release that contains part 1.

Without the timer, nothing of this runs, and the manual upgrade of `docs/database.md` stays valid. A deployer who stops using the program can name a digest in the service definition again.
