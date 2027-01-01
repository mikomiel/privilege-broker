# Install the dispatcher on a PVE node

The dispatcher runs on each node that hosts a granted container. The worker
reaches it through SSH with a short certificate from the broker. This guide uses
the sample files in `examples/node/`. They contain example addresses and the
example container 7001; change them before use.

Four controls restrict the access, and each one works without the others:

| Control | File | What it limits |
|---|---|---|
| SSH daemon | [`sshd_config`](../examples/node/sshd_config) | Only a broker certificate, one account and the worker's address; no terminal, forwarding or password |
| Forced command | [`pve-typed-dispatcher`](../examples/node/pve-typed-dispatcher) | Only the dispatcher with fixed paths and an empty environment |
| Dispatcher | [`policy.json`](../examples/node/policy.json) | Only a signed, unexpired and unused lease for a granted action and container |
| sudo | [`sudoers`](../examples/node/sudoers) | Only the exact container commands for the granted containers |

## One node for each container

A lease runs at most once on one node, because each node keeps its own claim
database. A second node does not know that the lease was used.

- For each container, let only one node execute its leases until they expire.
- Do not move a container to another node while a lease for it is still valid.
  This guide does not support that case.

[Configuration](configuration.md#target-dispatcher) describes the limit.

## Requirements

- The Debian packages `python3-venv`, `sudo`, `openssh-server` and `procps` are
  installed.
- The system Python is 3.11 or newer.
- sudo is 1.9.10 or newer. Older versions do not support the regular expressions
  in the sample.
- You have the public key of the broker's user CA and the public key that
  verifies leases. No private key belongs on the node.
  [First installation](first-installation.md#9-connect-the-pve-node) shows how to
  get them.
- You prepare the files on a second machine, not on the node. It has `git`, Python 3 and the
  [GitHub CLI](https://cli.github.com/), signed in with `gh auth login`. A release up to
  0.13.0 also needs `uv` and has [limits for this machine](#install).

## Install

If the node has a dispatcher already, do not start here. Read
[replace a dispatcher](#replace-a-dispatcher-that-was-installed-another-way).

Work on another machine, in a new clone of the release tag, because the clone has
the sample files of that version. The commands replace its directory `wheels`.

```sh
git clone --branch vX.Y.Z --depth 1 https://github.com/mikomiel/privilege-broker.git
cd privilege-broker
```

First get the wheels. A release after 0.13.0 has one archive for each processor
architecture, `amd64` or `arm64`, with all wheels for Python 3.11 to 3.14 and
glibc 2.17 or newer. With the GitHub CLI, download the archive for the node's
architecture, verify it as [releases](releases.md) describes, and unpack it only
when the check passes:

```sh
file=privilege-broker-wheels_X.Y.Z_linux_amd64.zip
gh release download vX.Y.Z --repo mikomiel/privilege-broker --pattern "$file"
gh attestation verify "$file" --repo mikomiel/privilege-broker \
    --signer-workflow mikomiel/privilege-broker/.github/workflows/release.yml \
    --source-ref refs/tags/vX.Y.Z &&
    rm -rf wheels && python3 -m zipfile -e "$file" wheels
```

Releases up to 0.13.0 have no archive. For them, this machine must have the node's
architecture and a glibc that is not newer than the node's. Collect the wheels
there. If the node's Python is not 3.11, change the version in the `pip download`
command.

```sh
rm -rf wheels
uv build --wheel --out-dir wheels
uv export --frozen --no-dev --no-emit-project --output-file requirements.txt
uv run --no-project --python 3.11 --with pip python -m pip download --only-binary=:all: \
    --require-hashes --requirement requirements.txt --dest wheels
```

Put the sample files and the two public keys into one directory. Edit the
addresses in `sshd_config`, and the grants in `policy.json` and `sudoers`.
`policy.json` must be the same policy that the broker uses. To check the two
files, [compare them](configuration.md#compare-two-policy-files).

```sh
cp -r examples/node node-files
cp <broker user CA public key> node-files/user_ca.pub
cp <lease public key> node-files/lease.pub
```

Copy the directories `wheels` and `node-files` to an empty directory on the node.
Run the next commands in that directory as root. The node needs no access to a
package index.

1. Install the package in its own environment. The operating system's Python
   packages do not change.

   ```sh
   python3 -m venv /usr/local/lib/privilege-broker
   /usr/local/lib/privilege-broker/bin/pip install --no-index --find-links wheels privilege-broker
   ```

2. Create the account. Its name must be `pve-ai-ops`, because the broker writes
   that principal into each certificate. The password `*` permits no password
   login, but does not lock the account. sshd needs `/bin/sh` to start the forced
   command.

   ```sh
   useradd --system --shell /bin/sh --home-dir / \
       --no-create-home --password '*' pve-ai-ops
   ```

3. Create the directories. Only the claim directory belongs to the account.

   ```sh
   install -d -m 0755 /etc/privilege-broker /usr/local/libexec
   install -d -m 0700 -o pve-ai-ops -g pve-ai-ops /var/lib/privilege-broker-dispatcher
   ```

4. Install the files.

   ```sh
   cd node-files
   install -m 0644 policy.json lease.pub user_ca.pub sshd_config /etc/privilege-broker/
   install -m 0755 pve-typed-dispatcher /usr/local/libexec/pve-typed-dispatcher
   install -m 0644 privilege-broker-sshd.service /etc/systemd/system/
   visudo -c -f sudoers && install -m 0440 sudoers /etc/sudoers.d/privilege-broker
   ```

5. Test the files as the account of the dispatcher:

   ```sh
   setpriv --reuid=pve-ai-ops --regid=pve-ai-ops --clear-groups \
       /usr/local/lib/privilege-broker/bin/privilege-broker-dispatcher --check \
       --policy /etc/privilege-broker/policy.json \
       --lease-public-key /etc/privilege-broker/lease.pub \
       --claim-db /var/lib/privilege-broker-dispatcher/claims.sqlite3 \
       --lxc-conf-dir /etc/pve/lxc
   ```

   It must print `check passed`. It creates no claim database and does not test the
   sudo rules. The wrapper has no `--check`, so an SSH client cannot use it.

6. Start the daemon. Allow its port in the firewall only from the worker.

   ```sh
   systemctl daemon-reload
   systemctl enable --now privilege-broker-sshd.service
   ```

   Both SSH services use `/run/sshd`. A stop of the node's own `ssh.service`
   removes this directory. Restart `privilege-broker-sshd.service` after that.

Then configure the [worker command](configuration.md#worker-command). The
[sample unit](../examples/worker/privilege-broker-worker.service) runs it as a
service:

- Set the target to `pve-ai-ops@<node address>`. sshd refuses each other account.
- Set the SSH port to the `Port` value in `sshd_config`, 2222 in the sample. A node with
  another port can [name it in its target](configuration.md#ssh-port-of-a-target).
- Add the node's host key to the worker's known-hosts file, with that port:
  `[<node address>]:2222 ssh-ed25519 <key>`. For port 22, write the address alone. Read
  the key on the node itself, not through the network.

With more than one node, set all targets in one list. The worker skips a node that is
offline and tries the next one. Use addresses, or names that also resolve while the
node is offline. For this test, the worker opens a TCP connection and closes it, so
sshd logs connections from the worker that end before authentication. Do not let a
tool such as fail2ban block the worker for them. See
[a node that is offline](configuration.md#a-node-that-is-offline).

## Change the policy

Change `policy.json` and the sudo rules together. If the policy grants more than
sudo permits, the operation fails. If you remove a grant only from the policy,
the dispatcher refuses the operation, but the old sudo rule stays as an unused
permission. Remove it too.

## Upgrade or go back to an earlier version

[`privilege-broker-updater upgrade`](component-updates.md#update-a-node) does this with a check and an
explicit way back. After its first use, do not run `pip` as below.

Upgrade when no request is pending. Get the wheels of the version that you want
in an empty directory, as for the installation. Then name that version and
make pip replace the installed files:

```sh
/usr/local/lib/privilege-broker/bin/pip install --no-index --find-links wheels \
    --force-reinstall privilege-broker==<version>
/usr/local/lib/privilege-broker/bin/pip show privilege-broker
```

The last command must show the version that you want. Without the exact version
and `--force-reinstall`, pip can keep the old code and still report success.

Keep the claim database when you change the version, move or reinstall the
dispatcher. It is the record of used leases.

## Replace a dispatcher that was installed another way

Use this for a node with a dispatcher of this project that was not installed as
this guide or the [updater](component-updates.md) does it, when you want to keep
its claim database. Work as root on the node. The goal is the same database, one
way in, and the fixed wrapper.

1. **Find the present start.** Find the SSH daemon that accepts the worker, on
   the port in the worker's target. Read its settings for the account of the
   dispatcher, with the worker's address:

   ```sh
   ss -ltnp | grep sshd
   ps -ww -o pid,args -C sshd    # -f names the configuration file
   sshd -T -f /etc/ssh/sshd_config -C user=pve-ai-ops,host=worker,addr=198.51.100.88 |
       grep -E '^(forcecommand|authorizedkeysfile|authorizedprincipalsfile|trustedusercakeys) '
   ```

   A `forcecommand` of the daemon comes first. If it is `none`, the start is the
   `command=` of a line in an `authorized_keys` file, or the command in the
   certificate. The broker writes `/usr/local/libexec/pve-typed-dispatcher` into
   each certificate. Read that file and each program that it starts. The value of
   `--claim-db`, or of `claim_db_path` in your own program, is the claim
   database. Write down the account, the database, and each file and line that
   lets the worker in.

2. **Stop new operations.** Wait until no request is pending or approved. Stop
   each worker that uses this node, with `systemctl stop` of its unit. It first
   completes its operation. Then close the old way in on the node. Keep a copy of
   each file that you change:
   - If the SSH daemon serves only the dispatcher, stop and disable its unit, and its
     socket unit if it has one.
   - If not, remove the lines that let the worker in. sshd reads `authorized_keys` and
     principals files for each login, but its own configuration only at the start or a
     reload. So after a change of `sshd_config` or a file that it includes, run
     `sshd -t -f <its configuration file>` and then `systemctl reload` of its unit.

   Make sure that it is closed. `sshd -T` as in step 1 must no longer show the removed
   settings. It reads the file, so also look for `Received SIGHUP; restarting` in the
   journal of the unit after your change. If the worker used a fixed key, try a login with
   it: the node must refuse it.

   Then close the open connections from the worker's address to the port of the old daemon.
   For a daemon that serves only the dispatcher, leave out `and dst`:

   ```sh
   ss -tnp state established "sport = :22 and dst 198.51.100.88"
   ```

   Run `kill` for each process ID that it shows, and repeat both until `ss` shows no
   connection. This also closes your own session if it comes from that address. Do not look
   only for processes of the dispatcher or its account: a connection that is still in
   authentication has none, and could start the old dispatcher later.

   Make sure that nothing runs and that no process has the database open:

   ```sh
   account=pve-ai-ops    # the account from step 1
   db=$(readlink -f /var/lib/privilege-broker-dispatcher/claims.sqlite3)  # from step 1
   pgrep -u "$account" -af .
   ls -l /proc/[0-9]*/fd 2>/dev/null | grep -F "$db"
   ```

   The last two commands must print nothing. If not, wait and repeat them. For a
   shared account, `pgrep` also shows other processes: none of them may be a
   dispatcher.

3. **Check the database.** It must exist, and the account must read it:

   ```sh
   ls -l "$db"*
   setpriv --reuid="$account" --regid="$(id -g "$account")" --clear-groups python3 -I -c '
   import sqlite3, sys
   database = sqlite3.connect("file:" + sys.argv[1] + "?mode=ro", uri=True)
   print(database.execute("SELECT count(*), max(created_at) FROM dispatch_claims").fetchone())
   ' "$db"
   ```

   It prints the number of used leases and the time of the last one. Write both
   down. Do not open the database as root with SQLite. If there is no table
   `dispatch_claims`, this is not the claim database of this dispatcher: stop. If
   you cannot find the database of the dispatcher,
   [it is lost](#stop-all-access). Use an empty database only after that
   procedure, or if this node never accepted a lease for the lease key in
   `lease.pub`.

4. **Keep the database.** The new dispatcher runs as `pve-ai-ops`. If this account does not
   exist, create it now ([step 2 of the installation](#install)). Skip the rest of this step
   if step 3 permits an empty database. If not, choose one way.
   - **The same file.** Keep it if it is not below `/usr/local/lib/privilege-broker`
     or `/usr/local/lib/privilege-broker-releases`, and its directory is only
     for the claim database. Give the directory and the files to the new account,
     and name the path in the wrapper in step 6:

     ```sh
     chown pve-ai-ops:pve-ai-ops "$(dirname "$db")" "$db"*
     chmod 0700 "$(dirname "$db")"
     chmod 0600 "$db"*
     ```

   - **A copy**, only when the commands of step 2 print nothing. The new directory
     must hold no database. If `ls` shows a file there, stop: find which database
     is current. Copy the `-wal` file too, if it exists, because it can hold
     claims that are not in the main file:

     ```sh
     new=/var/lib/privilege-broker-dispatcher
     install -d -m 0700 -o pve-ai-ops -g pve-ai-ops "$new"
     ls -A "$new"    # must print nothing
     install -m 0600 -o pve-ai-ops -g pve-ai-ops "$db" "$new/claims.sqlite3"
     if [ -e "$db-wal" ]; then
         install -m 0600 -o pve-ai-ops -g pve-ai-ops "$db-wal" "$new/claims.sqlite3-wal"
     fi
     ```

     Run the command of step 3 for the new file, as `pve-ai-ops`. It must print
     the same two values.

   Never put an older copy in place, also not one from a backup. Never start with
   an empty database for the same lease key. **The dispatcher creates an empty
   database when the path in the wrapper has none, and `--check` passes then.**

5. **Build the version directory and the link.** Move the old wrapper away, so
   the updater does not read it. If `/usr/local/lib/privilege-broker` is a
   directory, rename it to `/usr/local/lib/privilege-broker-before`. Then
   [install the updater](updater.md#install-the-updater) and run `upgrade X.Y.Z`
   as [component updates](component-updates.md#update) describes, with the
   release of your broker or the previous minor release. The command needs a
   release after 0.13.0 that has the wheel file. On a node without a version, it
   creates the directory and the link.

6. **Install the node files** with steps 2 to 4 of the [installation](#install).
   Skip the account if it exists; its shell must be `/bin/sh`. Keep a copy of each
   file that you replace. `lease.pub` must be the key of your broker. If you kept
   the database at its old path, change `--claim-db` in the new wrapper.

7. **Check.** Run `ls -l` on the `--claim-db` path of the wrapper: the database
   must be there. Only if step 3 permits an empty database, no file may be there yet,
   and the first operation creates it. Then run [step 5 of the installation](#install)
   with that path.

8. **Permit operations again.** Make sure that the old way in stays removed: two
   ways in can use two databases. Start the daemon
   ([step 6](#install)), set the worker's target and known-hosts file as that
   section says, and start the worker. Make one real request for a granted
   container and approve it. It must succeed, and the command of step 3 must show
   one claim more, or exactly one if you started without a database. This proves that
   the dispatcher uses this database.

### Go back

**After the new dispatcher used a lease, the old one must use the same current
database.** An older copy permits that lease again. So the old way in opens last:

1. Stop new operations as in step 2. If the node has `privilege-broker-sshd.service`, also
   run `systemctl disable --now privilege-broker-sshd.service`, and close the connections
   to its port in the same way. Both ways in stay closed until point 5.
2. Restore the old programs and their settings, but not yet a file, line or daemon that
   lets the worker in. If you renamed the program directory, remove the link and give it
   its name back, as in [first use](component-updates.md#first-use).
3. Run the command of step 3 for the current database, the one in the new wrapper, as
   `pve-ai-ops`. Write both values down. Then give this database to the old dispatcher:
   - If it can use the current path, set it to that path. Give the directory and the
     files to its account, with the commands for the same file in step 4 and the old
     account in place of `pve-ai-ops`.
   - If not, move the old database files at its path away, also `-wal` and `-shm`. Copy
     the current database and its `-wal` file there with the `install` commands of step 4
     and the old account as the owner. This account must also own the directory.
4. Run the command of step 3 as the old account, for the path that the old dispatcher
   uses. It must print the same two values. If not, stop here.
5. Restore the old way in. For `sshd_config`, also run `sshd -t` and reload the daemon, as
   in step 2. Then start the worker with its old target.

If you go back before step 6, the old database is still the current one: in point 3, only
give its directory and files back to the old account. If you started without a database
and no operation ran, there is still none, so leave out points 3 and 4.

Releases 0.2.0 to 0.13.0 have the same claim table. A later release may only add
to the database, and the dispatcher of the previous minor release must work with
it. A CI test uses one database with the previous minor release and the current
source, in both directions. Do not expect an older one to read a later database.

## Stop all access

A stop of the service refuses new connections, but keeps the open ones. An open
connection accepts more leases, also after its certificate expires. Close the
open connections too:

```sh
systemctl stop privilege-broker-sshd.service
pkill -u pve-ai-ops sshd
sleep 30
pkill -u pve-ai-ops sshd
```

The first `pkill` closes the connections that are ready for use. A connection
that is still in authentication does not belong to the account yet, so `pkill`
does not find it. After `LoginGraceTime` in `sshd_config`, 20 seconds in the
sample, it is closed or belongs to the account. The second `pkill` then closes
it. If you increase `LoginGraceTime`, wait longer. `pkill` returns 1 when it
finds no connection; that is not an error. All access is stopped only after the
last command.

An operation that already runs continues to its end. To interrupt it, use
`systemctl kill --kill-whom=all privilege-broker-sshd.service`. This can leave a
container operation half done, so use it only in an emergency and check the
container after it.

Do all four steps above also in these cases:

- **The claim database is lost.** With an empty database, a lease that has not
  expired can run again, also one that already ran, and the stored results are
  gone. Stop all access, then wait longer than the longest lease lifetime, 300
  seconds, before you start the service with a new database. The dispatcher
  refuses an expired lease by the clock of the node, so this clock must be right.
  Check the containers for operations that ran last.
- **The broker's user CA key changes.** Stop all access, only then replace
  `user_ca.pub`, and start the service. A connection that the old key opened
  would otherwise stay usable.

See [target dispatcher](configuration.md#target-dispatcher) for the checks and
the result format.

## Check the files without a node

This command builds the wheel, installs it in a clean Debian container and uses
the sample files with a real SSH daemon and real sudo. Only the container tool
is a substitute. The check itself has no network.

```sh
tests/node/run.sh
```

It needs uv, Podman and a Linux host with glibc, because pip downloads wheels for
the system on which it runs. Set `CONTAINER_ENGINE=docker` to use Docker. It shows
that:

- one lease runs once, and a replay returns the stored result
- sshd refuses a key without a certificate
- the dispatcher refuses a container without a grant
- sudo refuses commands outside the sample rules
- the steps in [stop all access](#stop-all-access) close open connections, also
  those in authentication, and let a running operation end
- only with Podman: `privilege-broker-updater return` checks the node with systemd and changes the version

It does not test each directive in `sshd_config`, a real PVE node or the systemd
unit.

## Install the pull executor (without SSH)

`privilege-broker-pve-executor` is the API-only alternative to the SSH
dispatcher above. It polls the broker outbound over mTLS, calls only the local
PVE loopback HTTPS API (`https://127.0.0.1:8006/api2/json` or `[::1]`), opens
no listening port, and needs no SSH daemon or `sudo` rules. There is no
`sudo pct` parity backend. The base package is enough (no `server` extra).

| Sample file | Purpose |
|---|---|
| [`privilege-broker-pve-executor.service`](../examples/node/privilege-broker-pve-executor.service) | Hardened `Type=notify` systemd unit with no new privileges |
| [`pve-executor.env`](../examples/node/pve-executor.env) | All 15 `PVE_EXECUTOR_*` variables (paths and timeouts, no secrets) |
| [`pve-policy-v3.json`](../examples/pve-policy-v3.json) | Sample version 3 [target policy](configuration.md#target-policy) (version 2 also loads; [`policy.json`](../examples/node/policy.json)) |

See [Pull executor command](configuration.md#pull-executor-command) for every
variable rule, exit code, and state-database check.

### Requirements

- Python 3.11 or newer with `python3-venv`, and the verified release wheels
  prepared as in [Install](#install).
- Outbound HTTPS reachability from the node to the broker, plus local loopback
  access to the PVE HTTPS API.
- Trust and credential material for this node (no SSH CA key belongs here):
  - broker TLS CA certificate (`broker-ca.pem`)
  - mTLS client certificate and private key for this executor identity
    (`executor-cert.pem`, `executor-key.pem`)
  - Ed25519 lease-verification public key (`lease.pub`)
  - local PVE API CA certificate (`pve-ca.pem`)
  - node-local `--privsep=1` PVE API token file containing one ASCII line
    `USER@REALM!TOKENID=SECRET`, scoped to the granted targets with no
    administrative or cluster-modification role
  - the same [target policy](configuration.md#target-policy) file used by the
    broker (check parity with
    [compare two policy files](configuration.md#compare-two-policy-files))

### Steps

Run as root on the node after copying `wheels` and your prepared configuration
files into an empty directory. This guide installs the node executor into its
own virtual environment so any existing legacy SSH dispatcher stays untouched.

1. Install the base package in a dedicated virtual environment (no `server`
   extra, separate from `/usr/local/lib/privilege-broker` so legacy SSH
   rollback and updater-managed releases stay intact). Replace `<version>` with
   the release version you downloaded:

   ```sh
   python3 -m venv /usr/local/lib/privilege-broker-pve-executor
   /usr/local/lib/privilege-broker-pve-executor/bin/pip install --no-index \
       --find-links wheels --force-reinstall privilege-broker==<version>
   /usr/local/lib/privilege-broker-pve-executor/bin/pip show privilege-broker
   ```

   Without the exact version and `--force-reinstall`, pip can keep old code and
   still report success.

2. Create a dedicated unprivileged account with no login shell:

   ```sh
   useradd --system --shell /usr/sbin/nologin --home-dir / \
       --no-create-home --password '*' pve-pull-executor
   ```

3. Create the configuration and state directories (`StateDirectory=` also
   manages the `0700` state directory when systemd starts the unit):

   ```sh
   install -d -m 0755 /etc/privilege-broker
   install -d -m 0700 -o pve-pull-executor -g pve-pull-executor \
       /var/lib/privilege-broker-pve-executor
   ```

4. Install the files. Review every path, `PVE_EXECUTOR_ID`, capabilities
   (`ct.lifecycle` by default; add `ct.snapshot` only when intended), and
   timeouts in `pve-executor.env` before starting:

   ```sh
   install -m 0644 broker-ca.pem executor-cert.pem lease.pub pve-ca.pem \
       policy.json /etc/privilege-broker/
   install -m 0400 -o pve-pull-executor -g pve-pull-executor \
       executor-key.pem pve-executor.token /etc/privilege-broker/
   install -m 0600 -o root -g root pve-executor.env /etc/privilege-broker/
   install -m 0644 privilege-broker-pve-executor.service /etc/systemd/system/
   ```

   To keep `pve-executor.token` root-owned (`0400`) instead, uncomment
   `LoadCredential=pve_token:/etc/privilege-broker/pve-executor.token` in the
   unit and set `PVE_EXECUTOR_PVE_TOKEN_FILE` directly in
   `/etc/privilege-broker/pve-executor.env` to
   `/run/credentials/privilege-broker-pve-executor.service/pve_token` (`%d` is
   not expanded in `EnvironmentFile=`, and `EnvironmentFile=` overrides
   `Environment=`). See
   [private secret files](configuration.md#private-secret-files).

5. Run offline, side-effect-free validation as the executor account. It sends
   no network request and creates or modifies nothing in the original state
   database (though `DurableStore.copy_in_memory()` writes a private temporary
   copy when inspecting an existing WAL-mode database):

   ```sh
   set -a && . /etc/privilege-broker/pve-executor.env && set +a
   setpriv --reuid=pve-pull-executor --regid=pve-pull-executor --clear-groups \
       /usr/local/lib/privilege-broker-pve-executor/bin/privilege-broker-pve-executor --check
   ```

   Wait for the single `check passed` line (exit `0`). Exit `2` reports missing
   or invalid environment settings without echoing values; exit `1` reports an
   unusable file, token, or state database. If using `LoadCredential`, test
   against the systemd credential path (for example via `systemd-run`) because
   `/run/credentials/...` exists only inside a running unit.

6. Enable and start the unit:

   ```sh
   systemctl daemon-reload
   systemctl enable --now privilege-broker-pve-executor.service
   ```

   Keep `executions.sqlite3` across upgrades, stops, and reinstalls; it holds
   claimed and in-flight execution records used for `/recovery` reconciliation.

### Cutover scope and stopping behavior

This section covers standalone node-side executor installation and `--check`
only. Broker and MCP pull-mode cutover and rollback controls are tracked in
[Issue #397](https://github.com/mikomiel/privilege-broker/issues/397) and are
not yet part of this base revision; keep legacy SSH components (the SSH daemon
unit, `sshd_config`, `pve-typed-dispatcher`, `sudoers`, worker unit, and claim
database) untouched until `#397` lands and runtime verification completes.

On `systemctl stop`, `SIGTERM` only sets a flag checked between items in
`run_once()`, so an active recovery (`2 * B + P`, `300s` at defaults) or
candidate (`2 * B + 5 * P`, `1260s` at defaults, where `B` is
`PVE_EXECUTOR_BROKER_TIMEOUT` and `P` is `PVE_EXECUTOR_PVE_TIMEOUT`) runs to
completion before `STOPPING=1` is sent; the unit sets `TimeoutStopSec=1320`
accordingly. Stopping the executor never cancels an already-dispatched PVE
task: the task continues inside Proxmox VE and is reconciled read-only via
`/recovery` on restart.
