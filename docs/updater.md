# Updater

`privilege-broker-updater` installs a newer release of the broker service on its
host. It installs only the release that a person approved, and only if the
release workflow of this project attested it.

> **Do not use it for a real deployment yet.** The trial on a disposable host with
> real systemd and Podman and the guide for manual recovery are still missing
> ([issue #142](https://github.com/mikomiel/privilege-broker/issues/142)). The
> tests replace Podman, systemd and cosign. If an update cannot complete or
> return, the service stays closed, and this guide does not say how to repair it.

## Consent

The consent file names the one image that may run:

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
  release, not of one platform. The job summary of the
  [release workflow](releases.md) has it.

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
  `127.0.0.1:8940`.
- The service unit has `RequiresMountsFor=/var/lib/privilege-broker`.

`apply` needs a running release and a new release that have
`privilege-broker-state`. Releases 0.9.0 and earlier do not have it.

The host needs Podman, systemd and Python 3.11 or newer with `venv`.

## Install the updater

The updater imports only the standard library. Install the wheel of a release
later than 0.9.0 without its dependencies, in an environment that belongs to
root. It does not update itself.

First [verify the wheel](releases.md) with `gh attestation verify`. This needs a
GitHub login, so do it on another machine, note `sha256sum` of the wheel and copy
the file to the broker host. There, compare the sum, then run as root:

```sh
sha256sum privilege_broker-X.Y.Z-py3-none-any.whl
python3 -m venv /usr/local/lib/privilege-broker-updater
/usr/local/lib/privilege-broker-updater/bin/pip install --no-deps --no-index \
    ./privilege_broker-X.Y.Z-py3-none-any.whl
```

## Install cosign

The updater runs `/usr/local/bin/cosign`. The tests use version 3.1.7. This is
the file for `linux/amd64`; `arm64` is not tested. Run as root, and install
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
- `apply` returns 0 when the approved version runs, and 3 when work is in
  progress. The unit counts both as success.
- Each digest gets one attempt. After a failed one, each run fails until the
  consent file names another digest, or a person runs the command of the unit
  with `--retry`.
- A file `closed` of a person makes each run fail. See
  [closed state](configuration.md#closed-state).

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
