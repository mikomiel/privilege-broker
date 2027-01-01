# Update the bridge, the worker, the dispatcher and the MCP server

`privilege-broker-updater upgrade` installs a release of the components on their host.
It verifies the files of the release, keeps the earlier version, and goes back to it if
the new worker does not start. `return` goes back later. For the broker service, use
[`approve`](updater.md).

> **Update the broker first.** The broker works with components of its own minor release
> and of the previous one. The command cannot see the version of the broker.

It needs:

- [The updater](updater.md#install-the-updater) and [cosign](updater.md#install-cosign)
  on this host, and Python 3.11 to 3.14 with `venv`. An older updater does not have the command.
  Before the first use, `/usr/local/lib/privilege-broker-updater/bin/privilege-broker-updater upgrade --help`
  must give status 0. If not, [update the updater](updater.md#first-use-of-self-upgrade).
- HTTPS access to `github.com`, `api.github.com`, `release-assets.githubusercontent.com` and
  `tuf-repo-cdn.sigstore.dev`. From the last one, `cosign` gets the keys for its check.
  A host without this access uses [copied files](#a-host-without-internet-access).
- A release that has the file `privilege-broker-wheels_X.Y.Z_linux_ARCH.zip`.
- For a worker, a unit that starts a program below `/usr/local/lib/privilege-broker/`, as the
  [sample unit](../examples/worker/privilege-broker-worker.service) does. Its `CollectMode` must be
  `inactive`, the default of systemd. With another value, systemd forgets a failed stop.

On a node, also read [Update a node](#update-a-node).

## Update

Run this as root in a terminal. The first time, do the steps of [First use](#first-use):

```sh
/usr/local/lib/privilege-broker-updater/bin/privilege-broker-updater upgrade X.Y.Z
```

- `--worker-unit UNIT` names a worker unit other than `privilege-broker-worker.service`.
- `--with-mcp-server` also installs `bin/privilege-broker-mcp`. An update keeps it if an installed
  version has it.
- `--from DIRECTORY` uses [copied files](#a-host-without-internet-access) and no network.
- `--github-token-file FILE` reads an optional read-only GitHub API token from a root-owned regular file with
  mode `0600` or `0400` and no symlink in its path. The updater sends it only to `https://api.github.com`
  (default port, no redirects to other hosts) for attestation lookups; release downloads and child tools do
  not receive it. It cannot be used with `--from`. Without this option, requests are anonymous.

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
`Environment=`, a credential, `ReadWritePaths`, `ReadOnlyPaths`, `InaccessiblePaths`, or
`PrivateUsers`. The check repeats `ProtectSystem`, `ProtectHome`, and `PrivateTmp` (for a running
or restarting worker under `ProtectSystem`, it grants optional `ReadWritePaths=-...` for its
managed directories so absent directories are ignored without creating or re-owning them), but not
other sandbox settings. A stopped worker stays stopped and has no trial; its check repeats
`StateDirectory`, `CacheDirectory`, `LogsDirectory`, `ConfigurationDirectory` with their
`*DirectoryMode`, and `RuntimeDirectory` only when `RuntimeDirectoryPreserve=yes` or the runtime
directory does not yet exist (`RuntimeDirectoryPreserve=no`).

If the updater or the host stops in step 2 or 3, run the command again. It only goes back to
the earlier version and ends with a failure. Then run it again for the update.

If they stop before step 2 or after step 3, the next `upgrade` or `return` first puts the versions
in order. It removes the new version if that was never current and this update installed it. If the
new version is current, it removes the older versions, but not the one from before the update.

The first installation has no earlier version, so there is no way back with `return`: run `upgrade` again.

## Update a node

The commands are the same on a node with the [dispatcher](node-installation.md). The dispatcher starts
for each SSH session, so nothing stops: a session that runs keeps its version, and the next one
uses the new version.

The updater finds the dispatcher through `/usr/local/libexec/pve-typed-dispatcher`. It reads this
wrapper and does not change it. Before the link changes, also in a `return`, the new version checks
the policy, the lease key and the claim database. It runs the text of the wrapper as `pve-ai-ops`, with its
own path and `--check`. A failed check changes nothing. The check does not test the sudo rules.

- The question says if this check cannot run. It needs a script of `sh` or `bash` that has the command
  `/usr/local/lib/privilege-broker/bin/privilege-broker-dispatcher` exactly once and without quotation
  marks, as the [sample](../examples/node/pve-typed-dispatcher) does.
- The updater refuses a wrapper that is a link, that an account other than root can change, or that no
  account can execute. The check also fails if `pve-ai-ops` cannot read and execute the wrapper.
- It also refuses a wrapper that, apart from this program and comment lines, names a path in
  `/usr/local/lib/privilege-broker` or `/usr/local/lib/privilege-broker-releases`. An update changes and
  removes these directories, so nothing else, for example the claim database, can be there.

**The claim database stays where it is.** Both versions use it, so a used lease does not run again after
an update or a `return`. Do not copy it or put an older copy back.

For a dispatcher that was installed another way, first
[replace it](node-installation.md#replace-a-dispatcher-that-was-installed-another-way).

For the [first use](#first-use) on a node, wait until no request is pending. Without a worker, run only
`mv` and `upgrade`. Between them, each SSH session fails.

## Return to the other version

An update keeps the earlier version. To make it current again, run this as root in a terminal:

```sh
/usr/local/lib/privilege-broker-updater/bin/privilege-broker-updater return
```

It takes `--worker-unit` as `upgrade` does. It needs no network and no broker, and both
versions stay installed, so a second `return` goes forward again. Read the question: it names
both versions. The broker must also permit the version to which you return.

The other version first checks the settings of the worker and of the dispatcher. If this fails, nothing changes, and the
message has the reason: repair the setting, or [change the version by hand](#change-the-version-by-hand).
Then the worker stops and starts as in an update. A worker that systemd starts again and again
also stops and starts. A worker in the state `failed` stays stopped: if you need it, start it after the return.

`return` refuses if there is no other version, or more than one. With more than one, change the
version by hand.

If the worker does not run for 30 seconds after a `return`, no automatic way back exists: a person
must act.

## A host without internet access

Do this also on a host that can reach GitHub but not all hosts in the requirements above.
Without `--from`, `cosign` gets its keys from the network and does not use the trusted root below.

Use a trusted machine with internet access. It needs a [GitHub CLI](https://cli.github.com/) that has
the command `gh attestation`, with a login. `amd64` or `arm64` is the architecture of the host:

```sh
mkdir files && cd files
gh release download vX.Y.Z --repo mikomiel/privilege-broker \
    --pattern 'privilege-broker-wheels_X.Y.Z_linux_amd64.zip' \
    --pattern 'privilege-broker-mcp_X.Y.Z_linux_amd64.tar.gz'
for file in *.zip *.tar.gz; do
    gh attestation download "$file" --repo mikomiel/privilege-broker
done
```

The MCP server file is only necessary with `--with-mcp-server`, or if an installed version has it.
Copy the directory to the host, with the `sha256:....jsonl` files and all names as they are. Links are refused.

**The trusted root** decides which signatures are valid. Install it once, before the first use.
Make it on the trusted machine with [cosign](updater.md#install-cosign):

```sh
cosign trusted-root create --with-default-services --out sigstore-root.json
sha256sum sigstore-root.json
```

Copy it to the host separately from the release files, compare its checksum there, and install it:

```sh
install -d -o root -g root -m 0755 /etc/privilege-broker
install -o root -g root -m 0644 sigstore-root.json /etc/privilege-broker/sigstore-root.json
```

Only this path is used. **A trusted root in the directory of the release files is never used**,
because the person who can change those files could also change it. When Sigstore changes its keys,
a new release can fail the check: then make the file again in the same way.

On the host:

```sh
/usr/local/lib/privilege-broker-updater/bin/privilege-broker-updater upgrade X.Y.Z --from /root/files
```

## First use

The guides made a real directory at the path of the link. First make sure that
`/usr/local/lib/privilege-broker-updater/bin/privilege-broker-updater upgrade --help` gives
status 0.

Add the same options to `upgrade` below as for an [update](#update): `--from DIRECTORY` for a host
without internet access, `--github-token-file FILE` for authenticated `api.github.com` attestation
lookups, and `--with-mcp-server` to add the MCP server at the first use, because no
installed version has it yet.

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

Use this if [`return`](#return-to-the-other-version) refuses, or if the message says that a person
must act and the next run does not help. If the earlier worker does not start, first read its journal and
repair the cause, for example a setting. Then run the command again: it completes the return.

If that is not possible, set the link to an installed version. **Only a directory with the file
`complete` is an installed version.** Do not use another one or make this file. `ls` shows the
complete versions, and `earlier` in `exchange.json`, if this file exists, names the one to which
the next run goes. Leave out the `stop` line if `systemctl is-active privilege-broker-worker.service`
does not say `active` or `activating`:

```sh
cd /usr/local/lib/privilege-broker-releases
ls -d */complete
cat exchange.json  # Only after a run that did not complete.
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

Remove `upgrade.json` if it exists: with it, the next run can remove a version that you installed or
used. Remove `exchange.json` last, and if you started the worker, only when it runs. While it is there,
the next `upgrade` or `return` goes back to the version that it names.

## Trial of the components on a disposable host

[`scripts/component_trial.sh`](../scripts/component_trial.sh) tries `upgrade`, `return` and `self-upgrade`
with real systemd, the sample worker unit and the sample dispatcher wrapper. **Run it only on a new host
that you delete after it.** From a clone, as root:

```sh
scripts/component_trial.sh --this-host-is-disposable
```

It passed only if the last line is `TRIAL PASSED`. It uses files that it builds from the clone, a script
in place of the MCP server and a substitute for cosign, which checks no signature. The worker has no
broker, and no SSH session starts the dispatcher.
