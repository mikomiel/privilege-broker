# Update the bridge, the worker and the MCP server

`privilege-broker-updater upgrade` installs a release of the components on their host.
It verifies the files of the release, keeps the earlier version, and goes back to it if
the new worker does not start. For the broker service, use [`approve`](updater.md).

> **Update the broker first.** The broker works with components of its own minor release
> and of the previous one. The command cannot see the version of the broker.

It needs:

- [The updater](updater.md#install-the-updater) and [cosign](updater.md#install-cosign)
  on this host, and Python 3.11 to 3.14 with `venv`. An older updater does not have the command.
  Before the first use, `privilege-broker-updater upgrade --help` must give status 0. If not,
  [replace the updater](updater.md#install-the-updater).
- HTTPS access to `github.com`, `api.github.com`, `release-assets.githubusercontent.com` and
  `tuf-repo-cdn.sigstore.dev`. From the last one, `cosign` gets the keys for its check.
- A release that has the file `privilege-broker-wheels_X.Y.Z_linux_ARCH.zip`.
- For a worker, a unit that starts a program below `/usr/local/lib/privilege-broker/`, as the
  [sample unit](../examples/worker/privilege-broker-worker.service) does.

Do not use it on a node: it does not check the dispatcher yet.

## Update

Run this as root in a terminal. The first time, do the steps of [First use](#first-use):

```sh
/usr/local/lib/privilege-broker-updater/bin/privilege-broker-updater upgrade X.Y.Z
```

- `--worker-unit UNIT` names a worker unit other than `privilege-broker-worker.service`.
- `--with-mcp-server` also installs `bin/privilege-broker-mcp`. An update keeps it if an installed
  version has it.

The command shows both versions and asks. After your `y`, it does these steps:

1. It gets, verifies and builds the new version. The new worker checks its settings and files
   with the account and the environment files of the unit. **After a failure here, nothing was stopped.**
2. It stops the worker, which first completes its operation. This can take as long as
   `TimeoutStopSec` of the unit.
3. It changes the link `/usr/local/lib/privilege-broker` and starts the worker. The same
   process must run for 30 seconds. If not, the earlier version comes back.

Status 0 means that the new version is current. Each other status is a failure, and the
message names the current version. After a failure, the command removes the complete version that it
built, and the next try builds it again. It stays if it is current, if it is the only one, or if a
person must act. If the build itself failed, an incomplete directory stays until the next build.
**The trial does not prove that the worker reaches the
broker.** Read `journalctl -u privilege-broker-worker.service` after the update.

The question says if the check cannot run, for example because the unit has
`Environment=` or a credential. The check also does not repeat the sandbox of the unit.
A stopped worker stays stopped and has no trial.

If the updater or the host stops in step 2 or 3, run the command again. It only goes back to
the earlier version and ends with a failure. Then run it again for the update.

## First use

The guides made a real directory at the path of the link. First make sure that
`/usr/local/lib/privilege-broker-updater/bin/privilege-broker-updater upgrade --help` gives
status 0.

Before you start, note the output of `systemctl is-active privilege-broker-worker.service`.
Run the `systemctl` lines only if it is `active` or `activating`. If not, the worker does not run
or this host has none, so leave them out.

Stop the worker, rename the directory and update. The worker is stopped for the complete update:

```sh
systemctl stop privilege-broker-worker.service
mv /usr/local/lib/privilege-broker /usr/local/lib/privilege-broker-before
/usr/local/lib/privilege-broker-updater/bin/privilege-broker-updater upgrade X.Y.Z
```

If the worker ran before, start it:

```sh
systemctl start privilege-broker-worker.service
```

The bridge does not work between `mv` and the end of `upgrade`. Do not start a program
in the renamed directory: its programs name the old path, so they fail or use the new version.

To use the old installation again, also after a failed `upgrade`, give it its name back.
Leave out the `stop` line if the worker does not run now:

```sh
systemctl stop privilege-broker-worker.service
rm -f /usr/local/lib/privilege-broker
mv /usr/local/lib/privilege-broker-before /usr/local/lib/privilege-broker
```

If the worker ran before the first use, start it:

```sh
systemctl start privilege-broker-worker.service
```

After the first use, do not run `pip` in `/usr/local/lib/privilege-broker`.

## Change the version by hand

Use this to return to the earlier version, or if the message says that a person must act and
the next run does not help. If the earlier worker does not start, first read its journal and
repair the cause, for example a setting. Then run `upgrade` again: it completes the return.

If that is not possible, set the link to an installed version. **Only a directory with the file
`complete` is an installed version.** Do not use another one or make this file. `ls` shows the
complete versions, and `earlier` in `exchange.json` names the one from before the update.
Leave out the `stop` line if `systemctl is-active privilege-broker-worker.service` does not say
`active` or `activating`:

```sh
cd /usr/local/lib/privilege-broker-releases
ls -d */complete
cat exchange.json
systemctl stop privilege-broker-worker.service
ln -sfn /usr/local/lib/privilege-broker-releases/X.Y.Z /usr/local/lib/privilege-broker.new
mv -T /usr/local/lib/privilege-broker.new /usr/local/lib/privilege-broker
readlink /usr/local/lib/privilege-broker
```

`readlink` must print the path of the version that you want. Only then start the worker, and only
if it ran before: `is-active` said so, or `exchange.json` has `"ran": true`.

```sh
systemctl start privilege-broker-worker.service
```

Remove `exchange.json` last, and if you started the worker, only when it runs. While it is there,
the next `upgrade` goes back to the version that it names.
