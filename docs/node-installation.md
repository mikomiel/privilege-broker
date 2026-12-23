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

## Requirements

- The system Python is 3.11 or newer, with its `venv` module.
- sudo is 1.9.10 or newer. Older versions do not support the regular expressions
  in the sample.
- You have the public key of the broker's user CA and the public key that
  verifies leases. No private key belongs on the node.

## Install

First collect the wheels on a build machine, in a clone of this repository. Pip
selects wheels for the system on which it runs, so the build machine must be a
Linux system with glibc and the node's processor architecture. Its glibc must not
be newer than the node's. If the node's Python is not 3.11, change the version in
the third command. Pip checks each dependency against the hash in `uv.lock`.

```sh
uv build --wheel --out-dir wheels
uv export --frozen --no-dev --no-emit-project --output-file requirements.txt
uv run --no-project --python 3.11 --with pip python -m pip download --only-binary=:all: \
    --require-hashes --requirement requirements.txt --dest wheels
```

Copy the `wheels` directory to the node and run the next commands there as root.
The node needs no access to a package index.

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

4. Edit the sample files, then install them. `policy.json` must be the same
   policy that the broker uses. `lease.pub` and `user_ca.pub` are the two public
   keys.

   ```sh
   install -m 0644 policy.json lease.pub user_ca.pub sshd_config /etc/privilege-broker/
   install -m 0755 pve-typed-dispatcher /usr/local/libexec/pve-typed-dispatcher
   install -m 0644 privilege-broker-sshd.service /etc/systemd/system/
   visudo -c -f sudoers && install -m 0440 sudoers /etc/sudoers.d/privilege-broker
   ```

5. Start the daemon. Allow its port in the firewall only from the worker.

   ```sh
   systemctl daemon-reload
   systemctl enable --now privilege-broker-sshd.service
   ```

Then configure the [execution worker](configuration.md#agent-bridge-and-worker):

- Set the target to `pve-ai-ops@<node address>`. sshd refuses each other account.
- Set the SSH port to the `Port` value in `sshd_config`, 2222 in the sample.
- Add the node's host key to the worker's known-hosts file, with that port:
  `[<node address>]:2222 ssh-ed25519 <key>`. Read the key on the node itself, not
  through the network.

## Change the policy

Change `policy.json` and the sudo rules together. If the policy grants more than
sudo permits, the operation fails. If you remove a grant only from the policy,
the dispatcher refuses the operation, but the old sudo rule stays as an unused
permission. Remove it too.

## Upgrade and recovery

- Install new wheels with the same `pip` command and `--upgrade`. A dispatch that runs keeps
  the old code until it ends, so upgrade when no request is pending.
- Keep the claim database when you upgrade, move or reinstall the dispatcher. It
  is the record of used leases. With an empty database, a lease that has not
  expired can run again. If the database is lost, stop the SSH daemon for longer
  than the longest lease lifetime (`MAX_LEASE_TTL_SECONDS`) before you use a new
  one.
- To stop all access from the broker, stop `privilege-broker-sshd.service`. This
  does not stop an operation that already runs.

See [target dispatcher](configuration.md#target-dispatcher) for the checks and
the result format.

## Check the files without a node

This command builds the wheel, installs it in a clean Debian container and uses
the sample files with a real SSH daemon and real sudo. Only the container tool
is a substitute. The check itself has no network.

```sh
tests/node/run.sh
```

It needs uv and Podman. Set `CONTAINER_ENGINE=docker` to use Docker. It shows
that one lease runs once, that a replay returns the stored result, and that each
control refuses what it must refuse. It does not test a real PVE node or the
systemd unit.
