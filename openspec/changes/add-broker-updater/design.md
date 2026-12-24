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
| 1 | Anything else, also a closed service or an unfinished update that `check` finds. The message names the step |

A failed unit is the only alarm that the product gives. The sample unit accepts status 3 as success and has a time limit for the whole run, so a program that hangs also ends as a failure. The deployer connects its own alert to the unit.

The sample timer starts the program 2 minutes after the start of the host and then every 15 minutes. To pause updates, a person or a deployment tool stops the timer. To limit updates to some hours, the deployer changes the timer. The program needs no setting for either.

### 2. Consent

One function returns the approved release: a version and a digest. Today it reads the file of `--pin`. It has one line:

```text
ghcr.io/mikomiel/privilege-broker:X.Y.Z@sha256:DIGEST
```

- Any other content is refused, for example another image name, a missing digest or a second line.
- The file must belong to root, and no other account may have write permission.
- The version must be higher than the running one. The same version is no work when the digest is one of the digests of the running image. The same version with another digest and a lower version are refused.

The program does not know how the line gets into the file. A person can write it, a deployment tool can install it, or an earlier command in the unit can fetch it. The program thus needs no forge, no token and no network protocol for the consent.

**The account that can change this file gives the consent.** The guide says this first. If an automatic merge can change the source of the file, no person consents.

With issue #141, a second function returns the same two values from an approval that the updater verified with passkeys that are pinned on the host. The nonce, the claim and the expiry of that approval belong to that change. Until then there is no interface, no registry and no option for a source, because only one exists.

### 3. Attestation

The program runs `cosign verify-attestation` with the type `slsaprovenance1` for the image with the digest. The certificate must have exactly this identity, with the version from the consent, and the issuer of GitHub Actions:

```text
https://github.com/mikomiel/privilege-broker/.github/workflows/release.yml@refs/tags/vX.Y.Z
```

- There is no option that skips the check. If the registry or the trust root does not answer, the update does not start.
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
| `ready` | Calls `/ready` on loopback with the token from the environment of the service. Status 0 only for a 200 |

- In progress is a pending request, an approval that nobody picked up yet, or a UniFi grant without a result, each only until its deadline. Each case ends within minutes without help. An old claim without a result does not count, because the update does not change it.
- The first two commands run in a new container of the earlier image, with the user of the image. It has only the database directory, no network, no capabilities and a read-only root. The program removes it by name after the time limit.
- `ready` runs in the container of the service. The program uses only the exit status of `in-progress` and `ready`, and limits the size of the backup.
- The program never opens the database file with root rights. The service account can write in that directory, so a changed file there must not reach a parser that runs as root.

The backup is in the product and not a script of the deployer. The image then has it, each deployer gets the same tested command, and the guide for a manual upgrade can use it too. The updater needs no other file on the host.

### 6. Closed state

While a file with the name `closed` is in the directory of the database, the service answers every call with 503 and a refusal code. Only `/ready` and `/metrics`, with their token, answer as usual. The service looks for the file on each call. Every result except "no such file" counts as closed.

This replaces a stop of the TLS frontend:

- It works with each frontend, and other sites of the frontend stay available.
- It stays after a restart of the host. A stopped frontend starts again by itself and would open a version on trial.
- The service runs with its real unit, settings, files and network, so the trial tests what will run.

A person can also create the file. If it exists and no update is unfinished, the updater changes nothing and returns status 1. A closed service is thus never silent, and the updater never opens a service that a person closed.

### 7. Exchange

The program holds a lock on its state directory, `/var/lib/privilege-broker-updater`. The directory belongs to root and is not visible in the container. It has the state file, the last backup and the cache of `cosign`. Each write goes to a new file, which is synced and renamed.

Each change in the state directory or the database directory is on the disk, with its directory, before the next step starts. A loss of power thus cannot change the order of the steps.

The state has one phase: `idle`, `open` or `trial`. It also has the ID of the earlier image and the last digest that failed.

| # | Step | If it fails |
| --- | --- | --- |
| 1 | Complete an unfinished update, see below. Without one, refuse to continue if `closed` exists | Status 1 |
| 2 | Consent and attestation, as in `check`. Refuse the digest that failed last, unless the person gives `--retry` | No change |
| 3 | Pull the image. Check that both images have `privilege-broker-state`, and that `ready` succeeds now | No change |
| 4 | `in-progress` | No change, status 3 |
| 5 | Phase `open`. Create `closed`, stop the service | Go to `open`, status 1 |
| 6 | `backup`, while the unit is inactive | Go to `open`, status 1 |
| 7 | Phase `trial`. Move the tags, start the service | Return |
| 8 | Within 5 minutes, `ready` succeeds for 30 seconds without a break, in one container with the new image | Return |
| 9 | Phase `open`, then go to `open` | The next run repeats it |

**Open:** remove `closed`, start the service, write `idle`.

**Return:** if `closed` does not exist, change nothing and end with status 1. Else stop the service, remove the `-wal` and `-shm` files, put the backup in the place of the database, move the tag to the earlier image, write the failed digest and the phase `open`, then go to `open`. The run ends with status 1. Before the start, the program clears the start limit of the unit, because a version that fails fast can reach it.

Step 1 thus has only two cases, and each can run again: `open` goes to `open`, and `trial` returns.

| Stop or restart of the host | What runs until the next run of the program | Then |
| --- | --- | --- |
| In 1 to 4 | The earlier version, open | A new attempt |
| In 5 or 6 | The earlier version, closed or open | Opened; no data was changed |
| In 7, 8 or a return | The earlier or the new version, closed | Return |
| In 9 | The new version, closed or open | Opened |

### 8. Why no decision is lost

- The service refuses calls before it stops, and the backup is made after it stopped. No call can thus write later than the backup.
- From the backup until the phase `open`, the service is stopped or closed. It takes no decision, sign-in, pickup or report.
- A return uses the backup only in the phase `trial` and only while `closed` exists. The phase becomes `open` before the service opens. If a person or another program opened the service in the trial, the updater does not put back the backup over new decisions.
- Nothing can use an approval between the backup and the opening, so the restored database gives no authority a second time.

The return always restores the database, also when the schema is the same. There is then only one path to test, and the updater needs no schema number. What is lost are rows that the maintenance of the new version wrote. The earlier version writes them again.

The check for work in progress is a courtesy to the people who wait, not a part of this protection. A request that arrives after the check can expire while the service is closed. Nothing runs without approval, and the requester makes a new request.

After the acceptance, the program never restores a backup. `docs/database.md` says why this is dangerous and how a person does it.

The program writes to the database directory only `closed` and the restored file. It opens the directory once, does not follow links, creates files with new names, gives them the owner of the database and the mode `0600`, and renames them. It refuses a database that is not a regular file or belongs to root.

## Threat model

The container holds the lease key, the SSH certificate key and the UniFi token. A bad image can thus approve operations without a passkey. The updater decides which image gets these files.

| Attacker controls | Can do | Cannot do |
| --- | --- | --- |
| The source of the consent | Choose a newer real release and the time of the update. Stop updates | Run its own code, or go back to an older release |
| The GitHub account or the release workflow | Publish a bad release with a correct attestation | Install it without a consent for its digest. But a person can take it for a normal release |
| Both | Run its own code on the broker | - |
| The registry or the network | Stop updates | Change an image |
| The running service | Delay updates, or cause a return or a closed service, through `closed` and false answers. Give a false backup, which only a return would use. Leave its own passkeys and sessions in the database, which an update does not remove | Choose the image, change the updater, its state or the consent, or let root read a database |
| A program on an agent host | Delay updates with new requests | Start or approve an update, unless it can change the source of the consent |
| Root on the broker host | Everything | - |

Compared with an update by hand, the program always checks the attestation and always has a backup. But the person no longer looks at the host at the time of the update. If the source of the consent and the release are both compromised, nothing stops the update. The passkey approval of issue #142 closes this gap for the source of the consent.

Root starts commands in the container of the service, and new containers with its data. A defect in the container runtime or the kernel is thus a remaining risk, as it already is for the service itself. An update does not repair a compromised broker.

An attestation says which workflow built the image. It does not say that the code is good.

`cosign` and the updater run as root and are trusted. A person installs both with a pinned checksum. The updater never replaces itself, so a bad release of the service cannot change the program that checks the next release.

## Risks

- **The service is not available during the exchange,** usually for less than 2 minutes, and until the next run after a stop. Requests are refused, not lost.
- **A return fails too.** The service stays closed or stopped, and the unit fails. The guide has the manual steps, which need neither the broker nor the updater. They start with a stop of the timer and end with the removal of the state file.
- **A new version does not respect `closed`.** Then a return could lose a decision. A test of the image checks the closed state before each release.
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

## Open decisions

| No. | Decision | Recommendation |
| --- | --- | --- |
| 1 | Should `apply` be used before the passkey approval exists? | Yes, if only a person can change the source of the file. Else use only `check`. |
| 2 | Should there be a waiting time between the consent and the update? | No setting. A deployer who wants it starts the timer once each night. |
