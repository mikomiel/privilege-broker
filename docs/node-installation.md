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

## Install

Work on another machine, in a new clone of the release tag, because the clone has
the sample files of that version. The commands replace its directory `wheels`.

```sh
git clone --branch vX.Y.Z --depth 1 https://github.com/mikomiel/privilege-broker.git
cd privilege-broker
```

First get the wheels. A release after 0.12.0 has one archive for each processor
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

Releases up to 0.12.0 have no archive. For them, this machine must have the node's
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
`policy.json` must be the same policy that the broker uses.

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
  expired can run again. Stop all access, then wait longer than the longest lease
  lifetime, 300 seconds, before you start the service with a new database.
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

It does not test each directive in `sshd_config`, a real PVE node or the systemd
unit.
