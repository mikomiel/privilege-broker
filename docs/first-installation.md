# First installation

This guide goes from an empty host to the first request that you approve with a
passkey. It shows one path, not all options. You need some knowledge of Linux and
Proxmox VE. [Configuration](configuration.md) has the detail and the other options.
The service runs as a systemd unit, which the [updater](updater.md) needs. For a
service that you started with `podman run`, see
[Move an existing podman run installation](#move-an-existing-podman-run-installation).

At the end of step 8, an agent has made a request and you have approved it, but nothing
has run, because there is no worker yet. Only after
[step 9](#9-connect-the-pve-node) can an approved request change something on a node.

## The parts

| Host in this guide | Address | What runs there |
| --- | --- | --- |
| Broker host, `broker.example.test` | `192.0.2.20` | The approval service and the TLS proxy in front of it |
| Agent host | `198.51.100.88` | The bridge, which makes requests, and the worker, which uses an approved one |
| PVE node | `192.0.2.10` | The dispatcher, which runs the approved operation |
| Your computer or phone | any | A browser with a passkey |

The names, the addresses and the container 7001 are examples. Replace each one with
yours in all commands and files. The address of the agent host must be the one that the
broker host and the node see. With NAT, that is the address of the router.

**Use a separate host for the broker, for example a small virtual machine, and run no
agent and no other service on it.** The service trusts each process on its own host that
connects to `127.0.0.1:8940`. Such a process can say that it is any agent. It cannot
approve a request, because that needs your passkey. Do not grant operations on the guest
that runs the broker.

## What you need

- A broker host with Linux and systemd, with Podman 4.8 or later, OpenSSL, `curl`, `git`
  and the OpenSSH client, for example Debian 13 or Ubuntu 24.04. Debian 12 has Podman 4.3,
  which cannot read the unit file of step 5. This guide does not cover Docker: it has no
  such unit files, and the updater does not support it.
- An agent host with Linux, Python 3.11 or later with `venv`, OpenSSL, `curl`, `git` and
  the OpenSSH client.
- A name for the broker that your computer and the agent host can resolve. A passkey
  needs a name and does not work with an address.
- A Proxmox VE node for step 9. The [node guide](node-installation.md#requirements) lists
  what it needs.
- For step 9, a machine with `git`, Python 3 and the
  [GitHub CLI](https://cli.github.com/), signed in with `gh auth login`. It gets the files
  for the node. For a release up to 0.13.0, read the
  [node guide](node-installation.md#requirements) first.
- The correct time on all hosts.
- An authenticator: a security key, a password manager or the one of your device.
- A version number from
  [GitHub Releases](https://github.com/mikomiel/privilege-broker/releases). Replace
  `X.Y.Z` with it.

Run all commands as root, in one shell for each host, from step 1 to the end.

## 1. Get the files

On the broker host and on the agent host, clone the release tag, so that the sample files
match the images and the wheel:

```sh
umask 077
cd /root
git clone --branch vX.Y.Z --depth 1 https://github.com/mikomiel/privilege-broker.git
```

On the broker host, also get the two images:

```sh
podman pull ghcr.io/mikomiel/privilege-broker:X.Y.Z
podman tag ghcr.io/mikomiel/privilege-broker:X.Y.Z localhost/privilege-broker:current
podman pull docker.io/library/nginx:stable
```

With [Caddy](#use-caddy-in-place-of-nginx), skip the last line: its command pulls the image.

The local name `localhost/privilege-broker:current` changes only when you change it, or
when you set up the [updater](updater.md).

## 2. Make the keys and the policy

The service runs in its container with the user ID 10001. `getent passwd 10001` must show
nothing on the broker host, because an account with this ID could read the keys.

On the broker host, make the directories, the lease key and the SSH certificate authority
(CA) key:

```sh
install -d -m 0755 /etc/privilege-broker
install -d -m 0755 /etc/privilege-broker/service
install -d -m 0700 -o 10001 -g 10001 /var/lib/privilege-broker

openssl genpkey -algorithm ed25519 -out /etc/privilege-broker/service/lease.pem
ssh-keygen -q -t ed25519 -N '' -C privilege-broker-user-ca -f /etc/privilege-broker/service/user_ca
openssl rand -hex 32 > /etc/privilege-broker/service/monitoring-token
chown 10001:10001 /etc/privilege-broker/service/lease.pem /etc/privilege-broker/service/user_ca
chown 10001:10001 /etc/privilege-broker/service/monitoring-token
chmod 0400 /etc/privilege-broker/service/lease.pem /etc/privilege-broker/service/user_ca
chmod 0400 /etc/privilege-broker/service/monitoring-token
```

The monitoring token permits the [readiness](configuration.md#readiness) check, which this
guide and the updater use.

The policy says which operations an agent can request. Everything else is refused. The
example permits some operations on container 7001:

```sh
install -m 0644 /root/privilege-broker/examples/node/policy.json /etc/privilege-broker/service/policy.json
```

Change the container IDs in `/etc/privilege-broker/service/policy.json`. For a first trial,
use a container that nobody needs. [Target policy](configuration.md#target-policy) has the
rules for this file.

## 3. Write the configuration

On the broker host:

```sh
cat > /etc/privilege-broker/broker.env <<'END'
PVE_BROKER_LEASE_KEY_PATH=/config/lease.pem
PVE_BROKER_CA_KEY_PATH=/config/user_ca
PVE_BROKER_CERT_SOURCE=198.51.100.88/32
PVE_BROKER_POLICY_FILE=/config/policy.json
PVE_BROKER_MONITORING_TOKEN_FILE=/config/monitoring-token
PVE_BROKER_RP_ID=broker.example.test
PVE_BROKER_ORIGIN=https://broker.example.test
PVE_BROKER_MTLS_CLIENTS_JSON={"CN=agent-demo":"198.51.100.88"}
PVE_BROKER_ENROLLMENT_ENABLED=true
END
printf 'PVE_BROKER_ENROLLMENT_KEY=%s\n' "$(openssl rand -hex 32)" >> /etc/privilege-broker/broker.env
```

- `PVE_BROKER_RP_ID` and `PVE_BROKER_ORIGIN` are the name of the broker. Choose it now:
  a passkey works only for the name with which you made it.
- `PVE_BROKER_CERT_SOURCE` is the address from which the worker connects to the node.
- `PVE_BROKER_MTLS_CLIENTS_JSON` names the agent and its address. The name is the
  complete subject of its certificate from step 4.
- The last command makes the enrollment key, the secret that starts the first enrollment.
- The path of the database is not in this file. The unit file of step 5 sets it.

[Approval service](configuration.md#approval-service) describes each setting.

## 4. Make the certificates

A small private CA signs one certificate for the proxy and one for the agent. On the
broker host, make the CA:

```sh
install -d -m 0700 /root/privilege-broker-ca
cd /root/privilege-broker-ca

cat > ca.cnf <<'END'
[req]
distinguished_name = subject
[subject]

[ca]
basicConstraints = critical, CA:true, pathlen:0
keyUsage = critical, keyCertSign, cRLSign
subjectKeyIdentifier = hash
nameConstraints = critical, permitted;DNS:broker.example.test

[proxy]
basicConstraints = critical, CA:false
keyUsage = critical, digitalSignature
extendedKeyUsage = serverAuth
subjectKeyIdentifier = hash
authorityKeyIdentifier = keyid
subjectAltName = DNS:broker.example.test

[agent]
basicConstraints = critical, CA:false
keyUsage = critical, digitalSignature
extendedKeyUsage = clientAuth
subjectKeyIdentifier = hash
authorityKeyIdentifier = keyid
END

openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -out broker-ca-key.pem
openssl req -x509 -new -config ca.cnf -extensions ca -key broker-ca-key.pem \
    -subj "/CN=privilege-broker private CA" -days 1825 -out broker-ca.pem
```

Make the certificate of the proxy:

```sh
openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -out server-key.pem
openssl req -new -config ca.cnf -key server-key.pem -subj "/CN=broker.example.test" -out server.csr
openssl x509 -req -in server.csr -CA broker-ca.pem -CAkey broker-ca-key.pem -CAcreateserial \
    -extfile ca.cnf -extensions proxy -days 365 -out server-cert.pem
```

Make the certificate of the agent:

```sh
openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -out agent-key.pem
openssl req -new -config ca.cnf -key agent-key.pem -subj "/CN=agent-demo" -out agent.csr
openssl x509 -req -in agent.csr -CA broker-ca.pem -CAkey broker-ca-key.pem -CAcreateserial \
    -extfile ca.cnf -extensions agent -days 365 -out agent-cert.pem
```

These two certificates end after 365 days, and the CA certificate after 1825 days.
[Renew the certificates](#renew-the-certificates) before that. To see the identity of the agent as nginx reports it:

```sh
openssl x509 -in agent-cert.pem -noout -subject -nameopt RFC2253
```

Import `broker-ca.pem`, and no other file, as a trusted authority into the browser or the
system of your computer. A browser permits no passkey on a page with a certificate error.
The CA can sign only for the DNS name in `nameConstraints`, so it cannot give a certificate
for the DNS name of another site.

## 5. Start the service and the proxy

On the broker host, copy the files for the proxy:

```sh
install -d -m 0700 /etc/privilege-broker/proxy
install -m 0644 broker-ca.pem server-cert.pem /etc/privilege-broker/proxy/
install -m 0600 server-key.pem /etc/privilege-broker/proxy/
install -m 0644 /root/privilege-broker/examples/frontend/nginx.conf /etc/privilege-broker/proxy/nginx.conf
```

The [example](../examples/frontend/nginx.conf) needs only your name in `server_name`. Port
443 is for browsers and has no agent routes. Port 8443 is for agents and has no approval
pages. Its comments say what must stay when you change it. You can also
[use Caddy in place of nginx](#use-caddy-in-place-of-nginx).

Start the service. [The unit file](../examples/updater/privilege-broker.container) is a
Quadlet file: Podman makes the unit `privilege-broker.service` from it. Read it, then
install it:

```sh
install -D -o root -g root -m 0644 /root/privilege-broker/examples/updater/privilege-broker.container \
    -t /etc/containers/systemd/
systemctl daemon-reload
systemctl start privilege-broker.service
```

The unit also starts after a restart of the host. It needs no `systemctl enable`, and
`systemctl enable` refuses it.

Start the proxy:

```sh
podman run --detach --replace --name privilege-broker-proxy --restart always \
    --network host --read-only --tmpfs /run --tmpfs /var/cache/nginx \
    --volume /etc/privilege-broker/proxy:/etc/nginx/broker:ro \
    --volume /etc/privilege-broker/proxy/nginx.conf:/etc/nginx/nginx.conf:ro \
    docker.io/library/nginx:stable
```

The network of the host is necessary for both: the service accepts the proxy only from
`127.0.0.1`. Do not publish port 8940. On a host with SELinux, each volume also needs the
option `z`, for example `:/etc/nginx/broker:ro,z` for the proxy. In the installed unit
file, write `:/state:z` and `:/config:ro,z`, then run `systemctl daemon-reload` and
`systemctl restart privilege-broker.service`. The [updater](updater.md#needs-of-the-service)
is not tested with SELinux.

Let Podman start the proxy again after a restart of the host. The service does not need
this:

```sh
systemctl enable podman-restart.service
```

In the firewall, permit port 443 from your computer and port 8443 only from the agent host.

Check the service, and the proxy with the certificate of the agent:

```sh
podman exec privilege-broker privilege-broker-state ready
curl --connect-to broker.example.test:8443:127.0.0.1:8443 \
    --cacert broker-ca.pem --cert agent-cert.pem --key agent-key.pem \
    https://broker.example.test:8443/v1/broker/lease-public-key
```

The first command prints nothing and ends with status 0. Directly after the start it can
fail: repeat it for a few seconds. The second command prints the public lease key. Without
`--cert` and `--key`, it must show `400 No required SSL certificate was sent`. If a command
fails, read `journalctl -u privilege-broker.service` or `podman logs privilege-broker-proxy`.
Never publish the output of `podman inspect`, because it contains the enrollment key.

## 6. Enroll your passkey

Start the enrollment on the broker host. Replace `Your name` with your name; the console
and the audit log show it. The header `X-Broker-Enrollment-Key` has the enrollment key.
The command gives it to `curl` through a pipe, so that it is not in the process list:

```sh
sed -n 's/^PVE_BROKER_ENROLLMENT_KEY=/X-Broker-Enrollment-Key: /p' /etc/privilege-broker/broker.env |
    curl --header @- --header 'Content-Type: application/json' \
        --data '{"operator": "Your name"}' http://127.0.0.1:8940/v1/broker/enrollments
```

The reply has an `enrollment_id`. Within 5 minutes, open this page in your browser, with
the ID at the end, and select **Enroll passkey**:

```text
https://broker.example.test/v1/broker/enroll/ENROLLMENT_ID
```

The page must show `Passkey enrolled.` If the time is over, start the enrollment again. You
can do this 3 times in 15 minutes.

Now turn the enrollment off:

```sh
sed -i 's/^PVE_BROKER_ENROLLMENT_ENABLED=.*/PVE_BROKER_ENROLLMENT_ENABLED=false/' /etc/privilege-broker/broker.env
```

Then restart the service:

```sh
systemctl restart privilege-broker.service
podman exec privilege-broker privilege-broker-state ready
```

The restart removes the container and makes a new one, which reads `broker.env` again. As
in step 5, repeat the second command until it ends with status 0. A `podman restart` is not
the same: do not use it for the service. If you run the enrollment command again now, the
reply must be `{"detail":"not found","code":"route_not_found"}`.

With the enrollment off, the service does not need the enrollment key. After this check,
you can remove its line from `broker.env`:

```sh
sed -i '/^PVE_BROKER_ENROLLMENT_KEY=/d' /etc/privilege-broker/broker.env
```

The running container keeps the old value until the next
`systemctl restart privilege-broker.service`.

Open `https://broker.example.test/` and sign in with the passkey.

## 7. Install the bridge on the agent host

The bridge and the worker use one account and one state directory. On the agent host:

```sh
useradd --system --user-group --no-create-home --home-dir /nonexistent \
    --shell /usr/sbin/nologin privilege-broker-agent
install -d -m 0755 /etc/privilege-broker /usr/local/libexec
install -d -m 0700 -o privilege-broker-agent -g privilege-broker-agent /var/lib/privilege-broker-agent

python3 -m venv /usr/local/lib/privilege-broker
/usr/local/lib/privilege-broker/bin/pip install \
    https://github.com/mikomiel/privilege-broker/releases/download/vX.Y.Z/privilege_broker-X.Y.Z-py3-none-any.whl
chmod -R go+rX /usr/local/lib/privilege-broker
```

From `/root/privilege-broker-ca` on the broker host, copy `agent-cert.pem`,
`agent-key.pem` and `broker-ca.pem` to `/root` on the agent host, for example with `scp`.
On the agent host, install them and remove the copies:

```sh
cd /root
install -m 0400 -o privilege-broker-agent -g privilege-broker-agent \
    agent-cert.pem agent-key.pem broker-ca.pem /etc/privilege-broker/
rm agent-cert.pem agent-key.pem broker-ca.pem
```

Then remove `agent-key.pem` from `/root/privilege-broker-ca` on the broker host.

The [bridge command](configuration.md#bridge-command) starts from a wrapper that contains
its settings. The agent uses port 8443, but the link for you has no port:

```sh
sed 's#PVE_BROKER_URL=https://broker.example.test#&:8443#' \
    /root/privilege-broker/examples/bridge/privilege-broker-bridge > /usr/local/libexec/privilege-broker-bridge
chmod 0755 /usr/local/libexec/privilege-broker-bridge
```

## 8. Make and approve the first request

On the agent host:

```sh
printf '{"version": 1, "id": "%s", "operation": "request", "arguments": %s}\n' \
    "$(openssl rand -hex 16)" '{"action": "ct.start", "ct_id": 7001, "reason": "First trial"}' |
    runuser -u privilege-broker-agent -- /usr/local/libexec/privilege-broker-bridge
```

The reply has `"outcome": "ok"`, a `request_id` and an `approval_url`. Open the
`approval_url` in your browser within 5 minutes. Compare the action, the container and the
reason with your request, and approve it with the passkey. The page then shows
`Approval recorded`.

To see the decision as the agent, use the `request_id` in this command on the agent host:

```sh
curl --cacert /etc/privilege-broker/broker-ca.pem \
    --cert /etc/privilege-broker/agent-cert.pem --key /etc/privilege-broker/agent-key.pem \
    https://broker.example.test:8443/v1/broker/requests/REQUEST_ID
```

The `status` is `approved`. No worker runs yet, so nothing uses the approval now. **But it
stays usable until it expires, at most 6 minutes after you made the request. A worker that
starts before that starts the container.** Before you go on, repeat the command until the
`status` is `expired`. Do this for each request that you made in this step.

## 9. Connect the PVE node

Three files go to the node, and none of them is secret. On the broker host, make the
public lease key in the format that the dispatcher reads:

```sh
curl --silent http://127.0.0.1:8940/v1/broker/lease-public-key |
    sed 's/.*"public_key":"\([^"]*\)".*/\1/' > /etc/privilege-broker/lease.pub
```

| File on the broker host | Name in `node-files` |
| --- | --- |
| `/etc/privilege-broker/lease.pub` | `lease.pub` |
| `/etc/privilege-broker/service/user_ca.pub` | `user_ca.pub` |
| `/etc/privilege-broker/service/policy.json` | `policy.json` |

Follow [Install the dispatcher on a PVE node](node-installation.md#install) with these
files. Then configure and start the worker on the agent host. Start it only when each
request from step 8 is `expired`:

1. Copy [`worker.env`](../examples/worker/worker.env) to
   `/etc/privilege-broker/worker.env`. Set `PVE_BROKER_URL` to
   `https://broker.example.test:8443`, `PVE_WORKER_SSH_TARGETS` to `pve-ai-ops@192.0.2.10`
   and `PVE_WORKER_SSH_PORT` to `2222`.
2. Write the host key of the node to `/etc/privilege-broker/known_hosts`, as the node guide
   says. Give both files the mode `0644`.
3. Copy the [sample unit](../examples/worker/privilege-broker-worker.service) to
   `/etc/systemd/system/` and run
   `systemctl enable --now privilege-broker-worker.service`.

Now make a new request as in step 8 and approve it. This time the container starts, and
the console shows the result that the worker reported. Check on the node with
`pct status 7001`, because a report is not a proof.

## Use Caddy in place of nginx

[`examples/frontend/Caddyfile`](../examples/frontend/Caddyfile) has the same two ports,
paths and trusted headers as `nginx.conf`. It needs no change of the name. In step 5,
keep the three certificate files and the service. Use these commands in place of the two
that install and start nginx:

```sh
install -m 0644 /root/privilege-broker/examples/frontend/Caddyfile /etc/privilege-broker/proxy/Caddyfile
podman run --detach --replace --name privilege-broker-proxy --restart always \
    --network host --read-only --tmpfs /data --tmpfs /config \
    --volume /etc/privilege-broker/proxy:/etc/caddy/broker:ro \
    --volume /etc/privilege-broker/proxy/Caddyfile:/etc/caddy/Caddyfile:ro \
    docker.io/library/caddy:2.11.9@sha256:ba5419d52b77fc3e52d78418342ed27f009d9d36dbae790d12a5dfbbde1b4ab7
```

Its comments say what must stay when you change it. The two samples differ in these points:

- **No valid certificate on port 8443:** Caddy ends the TLS handshake, so the check in
  step 5 shows a TLS error of `curl` and no status 400.
- **Name on port 8443:** the client must connect with a name and send the same name in
  `Host`. Caddy answers other requests with status 421.
- **Chunked body:** Caddy refuses it with status 411, because it would pass on the trailers
  of the client. nginx accepts it and sends it on with its length. The bridge, the worker
  and a browser send the length.
- **Identity of the agent:** the two write the same text for a subject that has each of O,
  OU and CN at most once, in this order and in ASCII, as in step 4. For other subjects the
  text can differ, and Caddy can leave out parts: of two CN, only the last one stays. Never
  sign a subject that an agent chose.
- **Log:** `nginx.conf` writes one line for each request to the log of the container. The
  Caddy sample writes no access log.
- **TLS sessions:** with both samples, port 8443 resumes no session, so each new
  connection checks the certificate of the client. On port 443, which asks for no
  certificate, Caddy resumes sessions and `nginx.conf` does not.
- **Limits:** nginx refuses a header line above 8 KB. Caddy permits 32 KB for all headers
  together. Caddy limits the time for a complete request body and reply, and nginx the time
  between two parts.

To renew the certificate of the proxy, follow the next section: Caddy also reads the files
only at its start. For a certificate of a public CA, change only the `tls` line of port
443. Port 8443 keeps its certificate, so the agent needs no change.

## Renew the certificates

On the broker host, go to the directory of the CA with `cd /root/privilege-broker-ca`. Do
not run the first block of step 4 again: it makes a new CA, which the browser, the proxy
and the agent do not trust.

- **Proxy:** run the block "Make the certificate of the proxy" of step 4. Then install the
  two files and restart the proxy, because nginx reads them only at its start:

  ```sh
  install -m 0644 server-cert.pem /etc/privilege-broker/proxy/
  install -m 0600 server-key.pem /etc/privilege-broker/proxy/
  podman restart privilege-broker-proxy
  ```

- **Agent:** run the block "Make the certificate of the agent" of step 4. Copy and install
  the files as in step 7. Then run `systemctl restart privilege-broker-worker.service` on
  the agent host. The bridge reads the new files at its next call.
- **CA:** before the 1825 days are over, do the complete step 4 again. Import the new
  `broker-ca.pem` into the browser and remove the old one. Install the three files of the
  proxy as in step 5 and restart it, and install the files of the agent as above. Between
  these steps, requests and approvals can fail.

A certificate cannot be valid for longer than its CA. A renewal does not make the old
certificate of the agent invalid before its end.

## Move an existing podman run installation

For a service that an earlier form of this guide started with `podman run`. The data stays
in the directories of the host. You need release 0.10.0 or later and the Podman version of
[What you need](#what-you-need). With an earlier release,
[upgrade](database.md#upgrade) first. The service is down for a part of these steps, so
[make a backup](database.md#check-for-work-and-make-a-backup) first.

On the broker host, as root, take the files of the release that runs now, and give its
image the local name of the unit. Replace `X.Y.Z` with that release:

```sh
umask 077
git -C /root/privilege-broker fetch origin tag vX.Y.Z
git -C /root/privilege-broker checkout --detach vX.Y.Z
podman tag "$(podman container inspect --format '{{.Image}}' privilege-broker)" \
    localhost/privilege-broker:current
```

Make the monitoring token and set it. Skip this block if `broker.env` already has
`PVE_BROKER_MONITORING_TOKEN_FILE`:

```sh
openssl rand -hex 32 > /etc/privilege-broker/service/monitoring-token
chown 10001:10001 /etc/privilege-broker/service/monitoring-token
chmod 0400 /etc/privilege-broker/service/monitoring-token
printf '\nPVE_BROKER_MONITORING_TOKEN_FILE=/config/monitoring-token\n' >> /etc/privilege-broker/broker.env
```

The unit file sets the path of the database, `/state/broker.sqlite3`. Remove the old line,
then replace the container with the unit:

```sh
sed -i '/^PVE_BROKER_DATABASE=/d' /etc/privilege-broker/broker.env
podman stop privilege-broker
podman rm privilege-broker
install -D -o root -g root -m 0644 /root/privilege-broker/examples/updater/privilege-broker.container \
    -t /etc/containers/systemd/
systemctl daemon-reload
systemctl start privilege-broker.service
podman exec privilege-broker privilege-broker-state ready
```

The last command must end with status 0. Repeat only this command for a few seconds, and if
it still fails, read `journalctl -u privilege-broker.service`. If your settings, directories
or volume options differ from this guide, change the installed unit file before the start.
Keep `podman-restart.service` enabled for the proxy.

## Which file is secret

| File | Secret | Who reads it |
| --- | --- | --- |
| `service/lease.pem` | Yes. It can sign a permission for each operation in the policy | User ID 10001 in the container |
| `service/user_ca` | Yes. It can sign access to the node for the dispatcher account | User ID 10001 in the container |
| `service/monitoring-token` | Yes. It reads the readiness and the metrics of the service | User ID 10001 in the container |
| `broker.env` | Yes, while it has the enrollment key | root |
| `proxy/server-key.pem` | Yes. It can imitate the broker | root, for the proxy |
| `/root/privilege-broker-ca/broker-ca-key.pem` | Yes. It can make a certificate for each agent | root |
| `agent-key.pem` on the agent host | Yes. It can make requests as this agent | `privilege-broker-agent` |
| `/var/lib/privilege-broker-agent` on the agent host | Yes. It has the private SSH key of each open request, for a short time also its certificate, and the requests and results | `privilege-broker-agent` |
| `/var/lib/privilege-broker` | Private: requests, names and public passkey data | User ID 10001 in the container |
| `lease.pub`, `user_ca.pub`, `policy.json`, all certificates | No | Each account |

The names without a full path are in `/etc/privilege-broker` on the broker host.

## Where a real deployment must differ

- **Images:** `X.Y.Z` and `nginx:stable` are tags, and a tag can move. Verify and pin the
  digests, as [container image](configuration.md#container-image) says.
- **CA key:** keep `broker-ca-key.pem` offline, not on the broker host. A person who reads
  it there can be any agent.
- **Agent key:** make it on the agent host and move only the certificate request. Then the
  key is never on two hosts.
- **Certificate of the proxy:** a public name with a certificate of a public CA needs no
  import in a browser. Give it only to port 443, so the agent needs no change. With nginx,
  add `ssl_certificate` and `ssl_certificate_key` to that `server` block, and keep the two
  lines in the `http` block, which port 8443 uses. For Caddy, see
  [Use Caddy in place of nginx](#use-caddy-in-place-of-nginx).
- **Agent account:** the sessions of the agent must not run as `privilege-broker-agent` or
  as root. The agent could then read the key and the state of the bridge.
  [Bridge command](configuration.md#bridge-command) has the sudo rule.
- **Backup:** copy the database, and keep the keys in a protected place. If you lose the
  passkey, you need [the recovery on the host](database.md#recover-an-admin). Releases 0.9.0
  and earlier do not have it.
- **UniFi:** the proxy example has no UniFi routes. They need an additional login of the
  operator at the proxy, as [UniFi firewall approvals](configuration.md#unifi-firewall-approvals)
  says.

The proxy cannot protect against these cases:

- A process on the broker host that connects directly to `127.0.0.1:8940`.
- A stolen agent key that is used from the address of the agent. Remove the agent from
  `PVE_BROKER_MTLS_CLIENTS_JSON` and run `systemctl restart privilege-broker.service`.
- A person who controls the proxy, its files or the CA key.
- An operator who approves without reading the request.

## What to do next

- [Notifications](configuration.md#operator-notifications), so that you see a new request.
- [MCP server](configuration.md#mcp-server), which gives the bridge to an agent.
- [A second passkey](configuration.md#before-you-enable-it), before you lose the first one.
  Releases 0.9.0 and earlier do not have this page.
- [Readiness](configuration.md#readiness) and [alerts](configuration.md#alerts).
- [Updater](updater.md#first-setup), which installs a newer release that you approve.
- [Upgrade](database.md#upgrade) and [backup](database.md#check-for-work-and-make-a-backup).
