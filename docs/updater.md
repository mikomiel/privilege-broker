# Updater

`privilege-broker-updater` installs a newer release of the broker service on its
host. It installs only the release that a person approved, and only if the
release workflow of this project attested it. Its command `upgrade`
[updates the bridge, the worker, the dispatcher and the MCP server](component-updates.md) on their host, and
`self-upgrade` [updates the updater](#update-the-updater).

> **It needs release 0.10.0 or later on both sides of an update.** The
> [trial](#trial-on-a-disposable-host) passed with Podman 4.9 and systemd 255 on
> Ubuntu 24.04 (amd64), with a restart of the host during an update. It used local
> images. CI also tries the update from the newest public release to a local image, on amd64
> and arm64. An update between two public releases, SELinux and a loss of power
> were not tried. Keep your own [backup](database.md#upgrade), and read the
> [manual recovery](#manual-recovery) before the first update.

## Approve an update

To install a version, run this command as root in a terminal of the broker host:

```sh
/usr/local/lib/privilege-broker-updater/bin/privilege-broker-updater approve X.Y.Z
```

It takes the digest from the statement that the release workflow signed for exactly
this version. It pulls the image, and shows both versions, the release notes, the digest
and the change of the database schema, which the new image reads without write access.
After your `y`, it writes the [consent file](#consent), starts
`privilege-broker-updater.service`, waits, and reports the version that runs then.
If the running version, the consent or the last attempt changed during the question, or
if a run of the updater is active, it writes nothing, and you run it again.
Status 0 means that the version runs and is ready, status 3 that work is in progress, and
status 1 a refusal, no consent, a failed update, or a consent that changed during the run
so that another version runs. Status 1 also means that the updater unit reads another consent file,
so it does not install this consent: compare `--pin` with `ExecStart` of the unit.
An update can also fail after the new version started; the message names the version that runs.
After a successful update, it also [checks the lease key and the worker](#the-check-after-the-update).
After status 3 the timer tries again. If the timer is not active, nothing does: the message
says to start the timer, or to start `privilege-broker-updater.service` again later.
If the command says that it could not compare `--pin` with `ExecStart`, compare them yourself:
a run uses this consent only if the unit reads the same file.

- `--later` only writes the consent, and the timer starts the update if the unit reads that file.
- `--digest sha256:...` compares with a second source, for example the job summary of
  the [release workflow](releases.md). The command asks for it if the signed statements
  do not name exactly one digest.
- **Read the line about the schema.** If the schema changes, or if the change is not
  known, a return to the running version after the update needs the
  [backup](database.md#the-backup-of-the-updater).

The command needs a terminal. This only prevents an accident, for example a call from a
timer. It does not stop a process of root, which can open a terminal or write the file.

### The check after the update

`approve` reads the [facts of the service](database.md#show-the-lease-key-and-the-last-calls)
before the update and after it, and prints the result. This is only information: the status
stays 0, because the new version runs.

- **Lease key.** It is unchanged, or a warning shows both fingerprints. Each dispatcher and
  each UniFi executor trusts the earlier key and refuses the operations. Give the service the
  earlier key file and restart it, or install the new public key for each of them. The check
  does not see a key file that was replaced before the update without a restart.
- **Worker.** If a worker called the earlier version in the last 5 minutes, `approve` waits
  at most 60 seconds for its first call to the new version. Ctrl-C ends only this wait. A
  running worker calls about every 30 seconds, but **a worker of 0.14.0 or earlier calls only
  while it has a request or a report**. No call is normal only for such a worker without one.
  Else read `journalctl -u privilege-broker-worker.service` on its host. If the last
  look at the service in this time fails, the line says that the result is not known. The version
  that a component names is its own claim, not a proof.

If one of the versions does not have the command, as 0.14.0 and earlier, or gives no usable
data, one line says that nothing was checked, and why.

## Consent

`approve` writes this file. You can also write it by hand and wait for the timer, or
start `privilege-broker-updater.service`. The file names the one image that may run:

```text
ghcr.io/mikomiel/privilege-broker:X.Y.Z@sha256:DIGEST
```

A line in this file is an approval. It gives this image the lease key, the SSH
certificate key and the UniFi token, so the image can approve operations.
**Everyone who can change this file, or the source from which it comes, gives the
approval.** Use `apply` only if only a person can change that source. If an
automatic merge or an agent can change it, use only `check`.

- The file has this one line and nothing else.
- It belongs to root. Group and others cannot write to it. Its directory also
  belongs to root.
- The version is the running one or a newer one. The digest is the digest of the
  release, not of one platform. The notes of the GitHub Release and the job
  summary of the [release workflow](releases.md) have it.

```sh
install -d -o root -g root -m 0755 /etc/privilege-broker
printf '%s\n' 'ghcr.io/mikomiel/privilege-broker:X.Y.Z@sha256:DIGEST' > /etc/privilege-broker/approved-image
chown root:root /etc/privilege-broker/approved-image
chmod 0644 /etc/privilege-broker/approved-image
```

## Needs of the service

The sample units expect these values. Change them in the unit if yours differ.

- A systemd unit `privilege-broker.service` that runs a Podman container with the
  name `privilege-broker`, for example from a Quadlet file.
- Its image is `localhost/privilege-broker:current`, with `Pull=never`. Before
  the first start, pull the approved image by its digest and give it this tag.
- The database is `/var/lib/privilege-broker/broker.sqlite3` on the host.
  `PVE_BROKER_DATABASE` names the same file inside the container.
- `PVE_BROKER_MONITORING_TOKEN_FILE` is set, because `apply` calls
  [`ready`](database.md#check-that-the-service-is-ready). The service listens on
  `127.0.0.1:8940`, or on the port of `UVICORN_PORT`.
- The service unit has `RequiresMountsFor=/var/lib/privilege-broker`.

`apply` needs a running release and a new release that have
`privilege-broker-state`. Releases 0.9.0 and earlier do not have it.

The host needs Podman 4.8 or later, systemd and Python 3.11 or newer with `venv`. With an
earlier Podman, the sample unit has no writable `/tmp`. [`doctor`](#check-the-host)
checks most of these needs. SELinux is
not tested. There, the containers of the updater must also have access to the
directory of the database.

## First setup

A host from [First installation](first-installation.md) already has the
directories, the settings, the monitoring token and the unit. There, do step 3,
run `systemctl restart privilege-broker.service`, and continue with step 5. For a
service that you started with `podman run` as in that guide, first
[move it to the unit](first-installation.md#move-an-existing-podman-run-installation).

For another host, do all steps in this order. For a service that already runs in
another way, [make a backup](database.md#upgrade) and stop it first.

1. Create the directories. The image runs as the account 10001, which must also
   own a database that you bring:

   ```sh
   install -d -o root -g root -m 0755 /etc/privilege-broker
   install -d -o 10001 -g 10001 -m 0700 /var/lib/privilege-broker /etc/privilege-broker/service
   ```

2. Write the [settings](configuration.md) into `/etc/privilege-broker/broker.env`,
   with the mode `0600`. Put the keys, the policy and the token files into
   `/etc/privilege-broker/service`, readable only for the account 10001. The
   container sees this directory as `/config`.
3. [Install cosign](#install-cosign). The updater does not check the first image,
   so check it by hand. Continue only after status 0:

   ```sh
   cosign verify-attestation --type slsaprovenance1 \
       --certificate-identity https://github.com/mikomiel/privilege-broker/.github/workflows/release.yml@refs/tags/vX.Y.Z \
       --certificate-oidc-issuer https://token.actions.githubusercontent.com \
       ghcr.io/mikomiel/privilege-broker@sha256:DIGEST
   podman pull ghcr.io/mikomiel/privilege-broker@sha256:DIGEST
   podman tag ghcr.io/mikomiel/privilege-broker@sha256:DIGEST localhost/privilege-broker:current
   ```

4. Read [the Quadlet file](../examples/updater/privilege-broker.container), install
   it and start the service. If the policy grants a PVE operation, the service is
   ready only with `PVE_BROKER_CA_KEY_PATH` and `PVE_BROKER_CERT_SOURCE`. The last command must end with
   status 0. If it does not, find the failed check in [Readiness](configuration.md#readiness):

   ```sh
   install -D -o root -g root -m 0644 examples/updater/privilege-broker.container -t /etc/containers/systemd/
   systemctl daemon-reload
   systemctl start privilege-broker.service
   podman exec privilege-broker privilege-broker-state ready
   ```

5. Write this running version by hand into the [consent file](#consent).
6. [Install the updater](#install-the-updater). [`check`](#check-first) must give
   status 0. Then [install the units](#install-the-units). At the end,
   [`doctor`](#check-the-host) must give status 0.

## Install the updater

The updater imports only the standard library. Install the wheel of a release later than
0.13.0 without its dependencies, in directories that belong to root. Each version has its own
directory, and a link names the current one, so the updater can later [update itself](#update-the-updater):

```text
/usr/local/lib/privilege-broker-updater                  link to one of the versions
/usr/local/lib/privilege-broker-updater-releases/X.Y.Z   one version
```

If the first path is a directory on this host, use [First use of self-upgrade](#first-use-of-self-upgrade).

First [verify the wheel](releases.md) with `gh attestation verify`. This needs a
GitHub login, so do it on another machine, note `sha256sum` of the wheel and copy
the file to the broker host. There, compare the sum:

```sh
sha256sum privilege_broker-X.Y.Z-py3-none-any.whl
```

Then build the version as root. The host needs Python 3.11 to 3.14 with `venv`:

```sh
umask 022
new=/usr/local/lib/privilege-broker-updater-releases/X.Y.Z
mkdir -p "$new" && rm -f "$new/complete" && sync &&
    python3 -m venv --clear "$new" &&
    "$new/bin/pip" install --no-deps --no-index ./privilege_broker-X.Y.Z-py3-none-any.whl &&
    test "$("$new/bin/privilege-broker-updater" --version)" = X.Y.Z &&
    sync && touch "$new/complete" && sync && ls "$new/complete"
```

The empty file `complete` says that the version is complete. Continue only if the last line is
its path. If not, correct the cause and run the block again.

On a new host, make the link. The second command must print the version:

```sh
ln -sT "$new" /usr/local/lib/privilege-broker-updater
/usr/local/lib/privilege-broker-updater/bin/privilege-broker-updater --version
```

## Update the updater

An update of the service or of the components never changes the updater. Run this as root in a terminal:

```sh
/usr/local/lib/privilege-broker-updater/bin/privilege-broker-updater self-upgrade X.Y.Z
```

It shows both versions and asks. After your `y`, the installed updater gets the wheel of this release,
verifies its attestation with [cosign](#install-cosign) and builds the version. The new version must print
its version. Only then the link changes, in one step. Status 0 means that the new version is current.
After a failure, the message names the current version, and you can run the command again. The units
start the program through the link, so the next run of the timer uses the new version.

- It refuses a version older than the current one, and changes nothing while another run of the updater
  is active or an update of the service is not complete. Then wait, or start `privilege-broker-updater.service`.
- It keeps the earlier version. `self-upgrade --return` asks and makes it current again, without a
  network. A second `--return` goes forward again.
- `--from DIRECTORY` uses copied files and no network, as [for the components](component-updates.md#a-host-without-internet-access).
  The directory needs only the wheel and its attestation. Get them on the trusted machine:

  ```sh
  gh release download vX.Y.Z --repo mikomiel/privilege-broker --pattern 'privilege_broker-X.Y.Z-py3-none-any.whl'
  gh attestation download privilege_broker-X.Y.Z-py3-none-any.whl --repo mikomiel/privilege-broker
  ```

- `--github-token-file FILE` reads an optional read-only GitHub API token from a root-owned regular file with
  mode `0600` or `0400` and no symlink in its path. The updater sends it only to `https://api.github.com`
  (default port, no redirects to other hosts) for attestation lookups; release downloads and child tools do
  not receive it. It cannot be used with `--return` or `--from`. Without this option, requests are anonymous.
- It needs the same network access as an [update of the components](component-updates.md).

### First use of self-upgrade

An updater of 0.13.0 or earlier is a real directory at the path of the link. Its programs stop
when this directory gets another name, so `self-upgrade` refuses it, and you do this step once by hand.

1. Verify the wheel and build the version as in [Install the updater](#install-the-updater), but do not
   make the link. The present updater does not change. Use the same shell for the next steps.
2. On a broker host, run [`doctor`](#check-the-host) of the present updater, if it has the command, and note
   its failures. Then look at the timer, and write down both answers before you continue:

   ```sh
   systemctl is-enabled privilege-broker-updater.timer
   systemctl is-active privilege-broker-updater.timer
   ```

   Now stop the timer, and do not run another command of the updater. Without the timer, the first
   command fails, which is good:

   ```sh
   systemctl disable --now privilege-broker-updater.timer
   systemctl is-active privilege-broker-updater.service
   cat /var/lib/privilege-broker-updater/state.json
   ```

   Continue only if the second command prints `inactive` or `failed`, and the `phase` in the file is `idle`.
   A missing file is also good. With another phase, start `privilege-broker-updater.service` and read the
   file again. If you do not continue, do step 5.
3. Rename the old directory and make the link:

   ```sh
   mv -T /usr/local/lib/privilege-broker-updater /usr/local/lib/privilege-broker-updater-before &&
       ln -sT "$new" /usr/local/lib/privilege-broker-updater
   /usr/local/lib/privilege-broker-updater/bin/privilege-broker-updater --version
   ```

4. The last command must print the new version. On a broker host, run `doctor` again.
   `updater timer` fails, because the timer is stopped. A failure that does not come from the new updater is
   not a reason to go back, for example one from step 2, `updater unit` on a host without the units, or
   `update state` after a failed update.
5. Give the timer the state from step 2. Only if the first answer was `enabled`:

   ```sh
   systemctl enable privilege-broker-updater.timer
   ```

   Only if the second answer was `active`. This can start an approved update at once:

   ```sh
   systemctl start privilege-broker-updater.timer
   ```

   After each other answer, do nothing: the timer was paused, or the host does not have it.

**If step 3 or 4 fails,** use the old updater again, and then do step 5. This removes only the link:

```sh
rm -f /usr/local/lib/privilege-broker-updater
mv -T /usr/local/lib/privilege-broker-updater-before /usr/local/lib/privilege-broker-updater
/usr/local/lib/privilege-broker-updater/bin/privilege-broker-updater --help
```

Do not start a program in the renamed directory. Remove it when the new updater works. After the
first use, do not run `pip` in `/usr/local/lib/privilege-broker-updater`.

### Change the version of the updater by hand

Use this if `--return` refuses because there is more than one other version, or if the current updater does
not start. Only a directory with the file `complete` is an installed version. First do step 2 of the
[first use](#first-use-of-self-upgrade), without `doctor`, and its step 5 after the change. If the current
updater does not start and the phase is not `idle`, first do steps 1 to 5 of the
[manual recovery](#manual-recovery), which need no updater. Then change the version here. After that, do
the end of the manual recovery with the new updater: the consent file and `check`. The timer is the last step.

If `/usr/local/lib/privilege-broker-updater-releases/self-upgrade.json` exists, an earlier `self-upgrade`
is not complete. First run `self-upgrade --return` or `self-upgrade X.Y.Z` again, because each of them
completes or undoes it before its question. If the command refuses this file, or if you change the link
by hand, set the link first and then remove the file.

If an upgrade of the operating system removed the Python of the installed versions, none of them starts.
Then first build a version again as in [Install the updater](#install-the-updater).

To change the link:

```sh
ls -d /usr/local/lib/privilege-broker-updater-releases/*/complete
ln -sfn /usr/local/lib/privilege-broker-updater-releases/X.Y.Z /usr/local/lib/privilege-broker-updater.new
mv -T /usr/local/lib/privilege-broker-updater.new /usr/local/lib/privilege-broker-updater
/usr/local/lib/privilege-broker-updater/bin/privilege-broker-updater --version
```

## Install cosign

The updater runs `/usr/local/bin/cosign`. The tests use version 3.1.7. This is
the file for `linux/amd64`. For `linux/arm64`, use `cosign-linux-arm64` with the SHA-256
`c84ae4e7cf6e53144927a255cc74f160d737d916332d2e78eec681ec33b90977`. Run as root, and install
the file only if the check passes:

```sh
cd "$(mktemp -d)"
curl --fail --location --proto '=https' --output cosign \
    https://github.com/sigstore/cosign/releases/download/v3.1.7/cosign-linux-amd64
echo '51c91de4d1a42872db0067b48518175e8cb08f6c1d53c21bdc8cb1c552f53afe  cosign' | sha256sum --check - &&
    install -o root -g root -m 0755 cosign /usr/local/bin/cosign
```

## Check first

`check` changes no image, tag, service or database. Run it as root before you
install the timer:

```sh
/usr/local/lib/privilege-broker-updater/bin/privilege-broker-updater check \
    --pin /etc/privilege-broker/approved-image --container privilege-broker
echo $?
```

| Status | Meaning |
| --- | --- |
| 0 | The approved version runs |
| 3 | An attested update waits |
| 1 | A failure. The message names the step |

`privilege-broker-updater --version` prints only the installed version; it needs no root, file or network.

`check` also asks `api.github.com` for the newest public release of this project, so
GitHub sees the address of the host. If that release is newer than the running and the
approved version, one line names it, its release notes and the `approve` command, with the
path of the program that runs. The command repeats a `--pin` or `--container` of `check`
that is not the default; then add the other [options](#check-the-host) of this host. This is
information only: it is not an attestation or a consent, and it does not change a file or
the status. A failed lookup gives one line. `--no-release-notice` turns the lookup off.
`apply`, `approve` and `doctor` do not do it.

`--github-token-file FILE` reads an optional read-only GitHub API token from a root-owned regular
file with mode `0600` or `0400` (no symlink in its path) and sends it only to
`https://api.github.com` for the release lookup; it cannot be used with `--no-release-notice`.
Without it, requests are anonymous. If GitHub refuses the token, a second line says so.

## Check the host

`doctor` shows if this host is ready for an update. Run it as root, after the
installation and after a change of the host. It has the options and the defaults of `approve`:

```sh
/usr/local/lib/privilege-broker-updater/bin/privilege-broker-updater doctor
```

The first line names the version of the updater, which can differ from the version
of the service. Then each check gives one line: `ok`, `FAIL` with one correction, or
`not checked` with the reason. Some `ok` lines name in parentheses what was checked,
for example:

```text
Updater 0.16.0
ok: root
ok: Podman (5.4.2)
ok: cosign (3.0.2)
...
ok: running image (0.16.0)
...
ok: database (schema step 16)
...
ok: approved release (0.16.0, it runs)
...
```

With an approved newer version, the last of these lines is
`ok: approved release (0.17.0, the update waits)`. A line has no other text of another
program: without a version in the expected form, it has no parentheses.
The schema step comes from the `schema` command in the running container.
The text in parentheses is only information.

Status 0 means that no check failed, else the status is 1. An approved
newer version is `ok`, but not an older version, another digest of the running version,
or the digest of the last failed attempt. It does not check an attestation or the
registry; [`check`](#check-first) does.

`not checked: settings check before an update` means that the updater cannot repeat
the options of the service container, for example `User=` or a volume with `:Z`. An update
then does not check the settings while the service runs. Only the closed trial protects
it. This line does not change the status.

It changes no file, image, tag or unit. It runs the readiness command in the running
container, as `apply` does, so the service writes its own readiness row. The `schema`
command only reads the database.

## Install the units

Read [the service](../examples/updater/privilege-broker-updater.service) and
[the timer](../examples/updater/privilege-broker-updater.timer), and change the
paths and names if necessary. From a clone of the same release, as root:

```sh
install -o root -g root -m 0644 examples/updater/privilege-broker-updater.service \
    examples/updater/privilege-broker-updater.timer /etc/systemd/system/
systemd-analyze verify /etc/systemd/system/privilege-broker-updater.service \
    /etc/systemd/system/privilege-broker-updater.timer
systemctl daemon-reload
systemctl enable --now privilege-broker-updater.timer
```

**The last command can start an update at once**, if the host is up for more than
2 minutes. Then the timer starts a run 15 minutes after the end of the last one.
The service is closed for a part of an update.

A proxy needs `Environment=HTTPS_PROXY=...` in the service.

- A failed unit is the only alarm. Connect your alert to it. A run that systemd
  does not start, for example without the disk, does not make the unit failed.
  Watch also the time of the last successful run.
- `apply` returns 0 when the approved version runs and is ready, and 3 when work is in
  progress. The unit counts both as success. If the approved version runs but is not
  ready within a minute, each run fails until it is ready: read
  `journalctl -u privilege-broker.service` and [Readiness](configuration.md#readiness).
- Before it closes the service, `apply` runs
  [`check-config`](database.md#check-the-settings) of the new version. If a setting is
  invalid, the run fails, the service continues without a break, and the digest keeps
  its attempt. The consent stays, so the next run tries again.
  The check uses the present environment files, and the other options
  with which the running container was made: after a change of the unit, restart the
  service first. The message names only the setting; run the command by hand for the
  reason. If the new version does not have the command, or if the container has an
  option that the check cannot repeat, for example `--user`, `--mount` or a volume
  with `Z`, the run says `settings: not checked` and continues.
- The same occurs for a variable without a value in the options of the container
  (`-e NAME`), because Podman takes its value from the environment of the unit. The
  updater then checks no setting before it closes the service, not only this one.
- The updater does not look for `LoadCredential` in the service unit. It repeats only the
  volumes, secrets and variables of the running container. So it does not check that
  systemd can load a credential again at the next start, or a source that changed after
  the last start.
- Each digest gets one attempt. After a failed one, each run fails until you
  [approve](#approve-an-update) another version, or a person runs the command of the unit
  with `--retry`.
- A file `closed` of a person makes each run fail. See
  [closed state](configuration.md#closed-state). A file `closed-by-updater` in the
  phase `idle` does too, for example after the loss of the state file. Do not only
  remove it: the running version and the database possibly do not belong together.
  Use the [manual recovery](#manual-recovery).

Show the last run with `journalctl -u privilege-broker-updater.service`.

## Stop the updates

```sh
systemctl disable --now privilege-broker-updater.timer
systemctl is-active privilege-broker-updater.service
```

A run that already started continues. Wait until the second command does not
print `activating`. Do not stop the service of the updater during a run: the
broker can then stay closed until a next run completes the update. For the same
reason, if a run failed and the broker is closed, keep the timer or start the
service of the updater again.

## Manual recovery

Use it if the service stays closed or stopped although the updater ran again. It
needs root on the broker host, but no approval of the broker and no updater. First
read the message of the last run. If a full disk, the network or Podman was the
cause, correct it and start `privilege-broker-updater.service` again: this is
safer than a manual recovery.

The state file `/var/lib/privilege-broker-updater/state.json` is JSON:

| Field | Meaning |
| --- | --- |
| `phase` | `idle`: no update is open. `open`: the image in `image` must run. `trial`: the new version was not accepted |
| `image` | In the phase `open`: the ID of the image that must run |
| `previous` | In the phase `trial`: the ID of the earlier image. The tag `localhost/privilege-broker:previous` names it too |
| `backup_sha256`, `backup_inode` | In the phase `trial`, or kept when a live database stays: the SHA-256 and the inode number of `update-backup` |
| `database_uid`, `database_gid` | In the phase `trial`, or kept when a live database stays: the owner UID and GID of the database |
| `failed` | The digest of the last attempt without success |
| `database` | The path of the database |

1. Stop the timer, and [wait for its run](#stop-the-updates). Then close and stop
   the service, and keep the state. The file `closed` keeps the service closed until
   you open it. Continue only if the command prints that the service is stopped:

   ```sh
   systemctl disable --now privilege-broker-updater.timer
   touch /var/lib/privilege-broker/closed
   systemctl stop privilege-broker.service
   podman container exists privilege-broker || echo "the service is stopped"
   evidence="$(mktemp -d /root/broker-recovery.XXXXXX)"
   if [ -e /var/lib/privilege-broker-updater/state.json ]; then cp /var/lib/privilege-broker-updater/state.json "$evidence/"; fi
   ```

2. Choose the image and the database that belong together:

   | What you find | `image` | Database |
   | --- | --- | --- |
   | `open` | The ID in `image` | Keep it, except in the case below |
   | `idle` (or no `state.json`), and `closed-by-updater` exists | Keep the running image (`localhost/privilege-broker:current`) | Keep the live database unless you confirm it does not match the running version |
   | `trial`, and `update-backup` has the SHA-256 of the state | The ID in `previous` | `update-backup` |
   | `trial`, no `update-backup`, and `stat -c %i` of the database gives `backup_inode` | The ID in `previous` | Keep it, because it is already the backup |
   | `trial`, and the backup is lost or changed | The ID in `previous` | Another backup, with the steps of [Restore a backup](database.md#restore-a-backup) |
   | `trial`, but you want to accept the new version | The ID of the new image | Keep it |

   `podman image inspect --format '{{.Id}}' ghcr.io/mikomiel/privilege-broker@FAILED`
   gives the ID of the new image. Replace `FAILED` with the value of `failed`.

   **If `closed-by-updater` is missing in the phase `trial`, or if the new version
   becomes ready and open during the trial,** only the present database has its
   decisions. The updater keeps the live database, the running version and the
   backup metadata (`previous`, `backup_sha256`, `backup_inode`) in the state so a
   person can decide whether to keep the new version or restore `update-backup`.
   When `closed-by-updater` is still on disk, it stays there so later runs keep
   failing until a person acts. Prefer keeping the live database: restoring
   `update-backup` after possible live access can re-enable revoked passkeys or
   ended sessions, so complete steps 3 to 6 of
   [Restore a backup](database.md#restore-a-backup) while closed (wait 5 minutes,
   sign out all sessions, check and revoke passkeys, rotate audit export) before
   reopening; see [The backup of the updater](database.md#the-backup-of-the-updater).

   **If `closed-by-updater` exists while no update is open (`phase` is `idle`
   or `state.json` is missing),** the service stays closed, `apply` refuses with
   `closed: closed-by-updater next to the database; no update starts`, and
   `doctor` reports the file. Confirm that the running image and live database
   belong together (if `backup_sha256` and `backup_inode` remain in
   `state.json`, treat it as a preserved live database from an earlier trial),
   then continue with steps 4 and 5 using the running image as `image` (and step
   3 only if you replace the database).

3. Only if you replace the database: set `backup` to the path of the backup. The
   present files go to the evidence, because an old `-wal` file can damage the
   restored database:

   ```sh
   database=/var/lib/privilege-broker/broker.sqlite3
   owner="$(stat -c %u "$database")" group="$(stat -c %g "$database")"
   for file in "$database" "$database-wal" "$database-shm" "$database-journal"; do
       if [ -e "$file" ]; then mv "$file" "$evidence/"; fi
   done
   install -o "$owner" -g "$group" -m 0600 "$backup" "$database"
   ```

4. Set `image`, and start this version closed:

   ```sh
   podman tag "$image" localhost/privilege-broker:current
   sync
   systemctl reset-failed privilege-broker.service || true
   systemctl start privilege-broker.service
   ```

   Repeat only the next command until it ends with status 0. If it does not within a
   minute, read `journalctl -u privilege-broker.service`, and do not continue:

   ```sh
   podman exec privilege-broker privilege-broker-state ready --closed
   ```

5. Open the service. Remove the state file last:

   ```sh
   rm -f /var/lib/privilege-broker/closed-by-updater
   rm /var/lib/privilege-broker/closed
   podman exec privilege-broker privilege-broker-state ready
   rm -f /var/lib/privilege-broker-updater/state.json
   ```

Without the state file, the updater no longer knows which digest failed. Before you
start the timer again, write the running version or a newer good one into the
consent file, run [`check`](#check-first), and then
`systemctl enable --now privilege-broker-updater.timer`, unless the timer was paused
before. If you accepted the failed digest, the consent file already names the running version.

### Return to the earlier version after an update

A newer release is the better answer to a version that fails later. If you must
return, do the steps above with `image=localhost/privilege-broker:previous`. First
check that this tag names the version that you want, because a failed later attempt
also moves it:

```sh
podman image inspect --format '{{index .Labels "org.opencontainers.image.version"}}' localhost/privilege-broker:previous
```

Keep the database if [the earlier release can use it](database.md#return-to-an-earlier-release).
Otherwise set `backup=/var/lib/privilege-broker/update-backup`, and first read
[what you lose](database.md#the-backup-of-the-updater). If the consent file still
names the newer version, the timer installs it again.

## Trial on a disposable host

[`scripts/updater_trial.sh`](../scripts/updater_trial.sh) tries the updater, the
sample files and the manual recovery with real systemd and Podman. **Run it only on
a new host that you delete after it.** It refuses a host on which it finds the
paths, units, container or image of this guide, but it does not find a broker with
another layout. From a clone, as root:

```sh
scripts/updater_trial.sh --this-host-is-disposable before-reboot
scripts/updater_trial.sh --this-host-is-disposable after-reboot
```

The first command restarts the host at its end. The trial passed only if the second
one prints `TRIAL PASSED`. On a host that cannot restart, use `without-reboot`. It
kills the updater and restarts the service in place of the host, and says so.

The trial uses local images, a local registry, a wheel from the clone and a
substitute for cosign, which checks no signature. A CI job checks the real cosign
with a public release.

[`scripts/release_trial.sh`](../scripts/release_trial.sh) tries the update that you do: from the
newest public release to the source of the clone. It also needs a new host that you delete after it:

```sh
scripts/release_trial.sh --this-host-is-disposable
```

It checks the attestations of the image, the wheel and the sample files of the public release with the
real cosign, installs them, and writes an admin, a passkey and a request. A setting that the new version
refuses, a forced return and a good update must then keep each stored value and its storage type.
Only the new version is a local
image with a substitute for its signature. The trial does not update the updater and does not
restart the host.
