## Context

### Present source (facts)

Source state: release v0.17.0 (commit `65b8e17`).

- `privilege_broker/core/identity.py`: `TrustedProxyMtlsExtractor` accepts `X-Pve-Broker-Mtls-Identity` and `X-Pve-Broker-Mtls-Source-Ip` only when the peer is `127.0.0.1` or `::1`. It refuses a repeated header, an unknown identity and an address that the identity does not list. It parses each listed source with `ipaddress.ip_address`, so a range stops the start.
- `privilege_broker/unifi.py`: UniFi requesters and the UniFi executor use the same extractor and headers, as PVE executors (`PVE_BROKER_EXECUTORS_JSON`, `privilege_broker/pve/service.py`) and the read lane (`privilege_broker/pve/read_command.py`) do. The operator routes also need a loopback peer, one `X-Unifi-Broker-Operator` token and, for a change, the `Origin`.
- `privilege_broker/core/limits.py`: `X-Broker-Client-Address` counts only with `PVE_BROKER_TRUST_CLIENT_ADDRESS_HEADER` and a loopback peer. It affects request limits only.
- `privilege_broker/core/monitoring.py`: `/ready` and `/metrics` need the bearer token. They do not check the peer.
- `Containerfile`: uvicorn starts with `--host 127.0.0.1 --http h11 --no-proxy-headers`. `UVICORN_PORT` sets the port. The health check opens a TCP connection to `127.0.0.1`.
- `privilege_broker/core/state_command.py`: `ready` and `facts` call `127.0.0.1` over plain HTTP and send the monitoring token.
- `privilege_broker/updater.py`: `ready` and `facts` run with `podman exec`. Helper containers run with `--network=none`. `_service_options` repeats environment and volume options of the service. It ignores network and pod options.
- `examples/updater/privilege-broker.container` uses `Network=host`, `ReadOnly=true`, `DropCapability=all` and `NoNewPrivileges=true`. The sample proxies connect to `127.0.0.1:8940`.
- `privilege_broker/pve/read_command.py`: the read lane is a separate process. It listens only on `127.0.0.1` or `::1`, by default on port 8942, for a proxy on the same host.
- `privilege_broker/notifications.py`: an `http://` notification URL works only for a loopback address. The service sends no test message at start.
- `privilege_broker/pve/service.py`: `GET /v1/broker/lease-public-key` returns the key also when the identity is refused.
- `privilege_broker/pve/service.py`: a PVE approval needs a passkey. A PVE denial needs only the correct `Origin` header and no identity header.
- `examples/frontend/nginx.conf` and `Caddyfile`: port 443 is for browsers and asks for no client certificate. Port 8443 is for agents and needs one. Both listen on IPv4 only and forward neither `/ready` nor `/metrics`.

The broker never sees the TCP connection of the agent. The source address is what the proxy writes in a header. `PVE_BROKER_MTLS_CLIENTS_JSON` binds an identity to that claimed address. This is true today and in each option below.

With host networking, each process on the broker host can connect to port 8940 and assert any listed identity with a listed address. `docs/first-installation.md` says this.

### Facts of uvicorn 0.58.0 (the locked version)

These come from the installed package, not from a test of the running broker.

- `uvicorn/main.py` reads settings from `UVICORN_*` variables. `uvicorn/server.py` prefers `fd`, then `uds`, then `host`. Thus `UVICORN_UDS` or `UVICORN_FD` in the environment file of the container replaces the TCP listener, although the entry point passes `--host`.
- On a Unix socket, `get_remote_addr` returns no address, so `request.client` is `None`. The identity extractor and the UniFi operator check refuse such a call. `slowapi` `get_remote_address` returns `127.0.0.1` for it, so `client_address_key` would accept `X-Broker-Client-Address`. This is a gap in the present code. It affects request limits only.
- A new Unix socket gets mode `0666`.
- The HTTP implementation does not give the client certificate of a TLS connection to the application.

## Goals / Non-Goals

Goals: a proxy in another container can forward identity; the default stays loopback only; a neighbour container cannot assert identity; no setting trusts an unrestricted range.

Non-goals: see [the proposal](proposal.md).

## The TLS proxy is trusted for the approval page

A proxy that ends the TLS of the browser is trusted for the approval of the operator. This is true today with host networking and loopback, and in each option below. A separate container does not reduce this trust.

Such a proxy serves the approval page on the WebAuthn origin. It can change each reply and read the session cookies. A compromised proxy can thus misuse an approval of an operator for a request of its own. The broker cannot detect this. The policy still limits which operations a request can contain.

With admin management on, a compromised TLS proxy can also misuse the confirmation of an admin change, and so keep access after the proxy is repaired. After an incident, a person must check the admins and passkeys on the broker host.

The deployer must thus protect the proxy, its image, its files and its TLS key as strictly as the broker. `docs/first-installation.md` lists a person who controls the proxy as a case without protection. The documentation must also name these effects, for host networking too.

## Options

"Neighbour" is another container on the same host that is not the proxy.

Two cases are different in all options:

- **A process that can only assert headers** can create requests as each listed agent, read and cancel its requests, report false PVE results and collect the lease of an approved request. A PVE certificate is bound to the SSH key of the request. The process can also deny a pending PVE request if it knows the request ID. It cannot approve, because an approval needs a passkey. A caller that asserts a UniFi or PVE executor can claim an approved request and report a false result. No released part creates PVE executor requests yet.
- **A compromised proxy** can do all of this. It can also misuse the passkey of an operator, as the section above says.

### Option 1: shared network namespace

The proxy and the broker share one network namespace. They do not share the IPC, UTS, PID or mount namespace. The proxy connects to `127.0.0.1:8940`. No trust rule changes.

- **Who can assert:** each process in that namespace (broker, proxy, each other container that someone adds to it) and root on the host. A host process without root cannot, unless the port is published or forwarded. This is narrower than host networking today.
- **Compromised neighbour outside the namespace:** it has no path to port 8940. This holds only while the port is not published and the kernel drops packets to `127.0.0.1` from other hosts (`route_localnet=0`, the Linux default). It can reach the two proxy listeners, on the published ports and possibly directly on the pod address. On port 8443 it needs a client certificate and the listed source address. On port 443 it needs no certificate and has the same access as each browser that reaches the port.
- **Compromised member of the namespace:** it can assert each listed identity. It can also take the place of a broker that is down, and with `CAP_NET_RAW` it can possibly read the loopback traffic. Thus the pod has no other application container.
- **Source address:** the proxy must see the real address of the agent. A published port can translate it. The broker then refuses the agent (fail closed), or a deployer lists the translated address and the binding becomes useless. The test below must answer this.
- **Tokens:** they stay on the loopback interface of the namespace. No token crosses a bridge or a physical network between proxy and broker.
- **Code:** none for the trust rule, as far as the source shows. Nobody has run it.

### Option 2: Unix socket with file permissions

uvicorn listens on a socket in a directory that both containers mount. There is no TCP listener.

- **Who can assert:** each process with search permission on the directories and write permission on the socket: the proxy account, the broker account, root on the host and each container that gets the volume with a matching account. No network range is trusted.
- **Compromised neighbour:** without the volume, it has no path at all. With the volume and a matching account, it can assert each identity.
- **Source address:** as in option 1. The proxy still has its own namespace and writes the header. The socket does not repair address translation in front of the proxy.
- **Tokens:** they stay in the kernel. Only root can read them on the way.
- **Code:** the broker must accept a connection without a peer address, but only for the one configured socket path (`scope["server"]` holds it). "No peer" alone must never mean trusted.
- **Permissions:** uvicorn creates the socket with mode `0666`, so the directory is the only control, for example owner broker, a shared group and mode `0750`.
- **Cost:** new health check; `ready` and `facts` need a socket client; both sample proxies change; no TCP port for metrics, demo or host commands; a stale or missing socket is a new failure. `_service_options` skips the settings check of an update when the service uses `--group-add`, `--user` or `--userns`, or a volume with `:Z`.

### Option 3: list of proxy addresses with a second proof

A setting lists the addresses that can send trusted headers. An address alone is not sufficient: each container that can take that address could assert identity. The second proof is mTLS between proxy and broker, with a dedicated CA that signs only the proxy certificate.

- **Who can assert:** a holder of the proxy key whose connection comes from a listed address.
- **Compromised neighbour:** it can connect to the broker port and attack TLS and HTTP parsing. Without the key, it asserts nothing. With only the address, it asserts nothing. With the key and the address, it asserts everything.
- **Source address:** as in option 1.
- **Tokens:** the path crosses a network, so TLS is mandatory. Plain HTTP would show session cookies, the enrollment key, the operator and monitoring tokens and leases to a party on that network.
- **Refusals that it needs:** only single host addresses. A network, a prefix, `0.0.0.0` and `::` stop the start. Thus `0.0.0.0/0` is refused. A list without mTLS stops the start.
- **Cost:** the broker listens beyond loopback. uvicorn would check the certificate (`--ssl-cert-reqs`), but the application cannot see which certificate it was, so any certificate of that CA passes. The whole port becomes TLS, so `ready`, `facts`, monitoring and enrollment on the host need a client certificate. The deployer gets a second CA and renewals. This is the only option that could serve a proxy on another host.

### Effect on other parts

| Part | Option 1 | Option 2 | Option 3 |
| --- | --- | --- | --- |
| uvicorn | Same flags | `--uds` | Non-loopback host, TLS flags |
| Health check | Same probe. The unit must set it, see [Arrangement](#arrangement) | New socket probe | Same TCP probe |
| `privilege-broker-state ready`, `facts` | Same, with `podman exec` | Socket client | TLS client with certificate |
| Updater | Same calls; restart of the pod needs a test | Volume and account options need a test | Settings check needs the new files |
| Metrics scrape from the host | Port not reachable. Out of scope | No port | TLS client with certificate |
| Tokens between proxy and broker | Loopback of the namespace | Kernel socket | TLS on a network |

## Decision: option 1, shared network namespace in a pod

This is a recommendation on the condition that the test below passes. The [first run](#result-of-the-first-run) is not complete: it has no passkey enrollment, sign-in or approval. The default stays host networking and loopback only.

It adds no trust rule and no setting. The probe of the health check, `ready`, `facts` and uvicorn stay as they are. A deployer can return to host networking without a data change.

Option 2 has the finer control, by account instead of by namespace. It costs a new listener mode and changes to each local caller, and it gives the same source address result. Option 3 adds network exposure and key management.

The decision depends on the test below. If the test fails, no option is implemented under this change. The maintainer then revises the design.

### Arrangement

- A pod owns the namespace. A restart of the broker or the proxy then keeps it. Do not use `--network container:<broker>`: a restart of the broker would leave the proxy in an old namespace.
- The pod shares only the network namespace: `--share net`. The default of Podman also shares the IPC and UTS namespaces.
- The pod has two application containers, the broker and the proxy, and the infra container of Podman, which owns the namespace. The infra container and its image are part of the trusted base. The deployer adds no sidecar, exporter or debug container.
- The sample containers keep the hardening of the present deployment. The broker has a read-only root, no capabilities and no new privileges, as the present unit. The proxy has a read-only root with the temporary directories of the present guide.
- The pod sample uses nginx, and the test covers only nginx. The Caddy sample stays for host networking: in a pod it needs its own test first, because it has other writable directories, no access log and another refusal without a client certificate. Another proxy must set the verified identity and the client address for each request, and must remove the identity, operator and client address headers that a client sends. Traefik is not supported: its documentation shows that [PassTLSClientCert](https://doc.traefik.io/traefik/reference/routing-configuration/http/middlewares/passtlsclientcert/) writes its own `X-Forwarded-Tls-Client-Cert` headers, and its [Headers](https://doc.traefik.io/traefik/reference/routing-configuration/http/middlewares/headers/) examples set only fixed values.
- The pod sample with the updater needs Podman 5.0 or later, because Quadlet has pod units [only from 5.0.0](https://github.com/containers/podman/blob/v5.0.0/RELEASE_NOTES.md). The present sample keeps 4.8.
- The pod has its own bridge network, which no other container uses. It publishes only the proxy ports 443 and 8443, and never the broker port.
- The arrangement is IPv4 only, as the sample proxies are.
- The broker image, its entry point and `--host 127.0.0.1` stay the same.
- The sample unit of the broker sets `HealthCmd=privilege-broker-state ready`. Podman does not read the health check of the released OCI image, with or without a pod.
- The network has a fixed bridge name and a fixed subnet. Without them, Podman selects both, and a network that is made again can get other values. The forward rule then has no effect and gives no message.
- The reverse form also works on paper: the broker joins the namespace of a shared proxy. It gives each other member of that namespace the right to assert. It is not part of the supported sample.

### Not supported in the pod arrangement

A deployer who needs one of these stays with host networking.

- **Read lane:** it listens only on loopback of its own network namespace, so a proxy in the pod cannot reach it on the host. The pod has no third application container.
- **`/metrics` from the host:** the port is not published. The sample alerts and the counter of failed notifications are thus not available.
- **A notification URL on the host loopback:** in the pod, `127.0.0.1` is the pod. The URL must be `https://` to a server that the pod can reach. A loopback URL or a wrong destination does not stop the start.
- **Agents on the broker host:** also in containers on another Podman network. The proxy sees the gateway address of the bridge for calls over the host loopback and, without the forward rule, for containers on other networks. Never list the gateway address or an address of the broker host in `PVE_BROKER_MTLS_CLIENTS_JSON`, because many local callers share it.
- **IPv6.**

### Firewall

The present guide permits port 8443 only from the agent host. With host networking, rules for traffic that enters the host (INPUT) can do this. With a published port, the kernel translates the destination and forwards the packet, so INPUT rules do not filter it. The test confirmed this: with only an INPUT rule, the third machine still reached port 8443. An operator who keeps the old rules loses the limit without a message.

The control is a persistent rule in the forward path, which is back after a reboot and a firewall reload. It drops traffic to port 8443 of the pod that does not come from the agent host. The rule matches the bridge or the subnet of the dedicated network, not the address of the pod, because the pod has no fixed address. If port 443 has a limit today, it needs the same type of rule. A publish address, such as `--publish 192.0.2.10:8443:8443`, selects only the host address. It does not limit the callers. The rule also does not limit processes on the broker host or a container on the network of the pod, because their traffic does not pass the forward path. Without the rule, the client certificate and the source address binding still protect the agent routes.

This example for nftables passed a reload and a reboot in the test, with the bridge name that Podman selected. `192.0.2.88` is the agent host:

```text
table inet broker_pod
delete table inet broker_pod
table inet broker_pod {
    chain forward {
        type filter hook forward priority filter - 10; policy accept;
        oifname "broker0" tcp dport 8443 ip saddr 192.0.2.88 accept
        oifname "broker0" tcp dport 8443 drop
    }
}
```

- Put the rule in its own table in `/etc/nftables.conf` and enable `nftables.service`.
- Do not use only `ip saddr != 192.0.2.88 drop`. In an `inet` table it does not match IPv6.
- The file must not contain `flush ruleset`, which the default file of Debian has. A reload then also deletes the rules of Podman, and the published ports stop for all callers.
- Use `systemctl reload nftables`, not `restart`, because the stop also deletes all rules. To repair, run `podman network reload --all` or restart the pod.
- After each change of the network or the rule, repeat the call from a third machine.

The firewalld setting `StrictForwardPorts=yes` is not supported. The [netavark documentation](https://github.com/containers/netavark/blob/main/docs/netavark-firewalld.7.md) says that the publishing of rootful Podman then does not work, and that its separate firewalld driver bypasses the setting.

### Host commands

A host process can no longer call `127.0.0.1:8940`. Run these commands on the host. They work in the broker container, which has Python but no `curl`.

Start the first enrollment. The command reads the enrollment key from the environment of the broker container, so the key is not in the process list. Never run it in the proxy container and never give the key to that container.

```sh
podman exec broker-under-test python -c '
import http.client, json, os
service = http.client.HTTPConnection("127.0.0.1", int(os.environ["UVICORN_PORT"]), timeout=10)
service.request("POST", "/v1/broker/enrollments", json.dumps({"operator": "Your name"}),
    {"Content-Type": "application/json", "X-Broker-Enrollment-Key": os.environ["PVE_BROKER_ENROLLMENT_KEY"]})
print(service.getresponse().read().decode())'
```

Get the public lease key for the node, directly from the broker and not through the proxy:

```sh
podman exec broker-under-test python -c '
import http.client, json, os
service = http.client.HTTPConnection("127.0.0.1", int(os.environ["UVICORN_PORT"]), timeout=10)
service.request("GET", "/v1/broker/lease-public-key")
print(json.load(service.getresponse())["public_key"])'
```

Both Python programs gave the expected replies from a broker process of this source on loopback, without a container. They also worked with `podman exec` in the test.

`podman exec ... privilege-broker-state ready` stays the check for operators and the updater.

The check of port 8443 must run on the agent host, on a route that needs the identity, as the call of the test below. The present check with `lease-public-key` on `127.0.0.1` proves nothing about the identity.

### Monitoring

This change adds no monitoring listener, and the sample proxies stay as they are. The exact readiness check works with `podman exec`. A monitoring system on the host cannot read `/metrics` in the pod arrangement, so the sample alerts do not work there. A deployer who needs this stays with host networking, or makes and protects a separate listener, as `docs/configuration.md` already says. A sample for it needs its own issue.

## How to test option 1

Run this on a disposable host with rootful Podman 5.0 or later and netavark, a test state directory, test keys and a test policy. Never use the state of a live broker. Use a second machine as the agent and a third machine as another caller. Set `PVE_BROKER_MTLS_CLIENTS_JSON` to the name of the test certificate and the IPv4 address of the agent machine. Set the enrollment settings as in the guide. Let `broker.example.test` point to the test host on both machines and trust the test CA in the browser. Set a notification URL with `https://` to a test server that the pod can reach (a test CA needs `SSL_CERT_FILE` in `broker.env`, with a file in `/config`; use a separate CA, because the CA of the guide can sign only the name of the broker). Do not start a worker. All values here are synthetic.

```sh
podman network create --interface-name broker0 --subnet <a free private subnet> broker-test
podman pod create --name broker-test --share net --network broker-test \
  --publish 443:443 --publish 8443:8443
podman run --detach --pod broker-test --name broker-under-test \
  --health-cmd 'privilege-broker-state ready' \
  --read-only --cap-drop=all --security-opt=no-new-privileges \
  --env-file ./broker.env --env PVE_BROKER_DATABASE=/state/broker.sqlite3 \
  --volume ./state:/state --volume ./service:/config:ro localhost/privilege-broker:current
podman run --detach --pod broker-test --name proxy-under-test \
  --read-only --tmpfs /run --tmpfs /var/cache/nginx \
  --volume ./proxy:/etc/nginx/broker:ro \
  --volume ./proxy/nginx.conf:/etc/nginx/nginx.conf:ro <the nginx image that tests/test_frontend_containers.py pins>
```

Call used below, from the agent machine:

```sh
curl --max-time 10 --cacert broker-ca.pem --cert agent-cert.pem --key agent-key.pem -s -o /dev/null \
  -w '%{http_code}\n' https://broker.example.test:8443/v1/broker/requests/00000000-0000-4000-8000-000000000000
```

"No connection" in the table means: curl exits with 28 (timeout), the proxy log has no new line, and the third machine still gets an answer on port 443. Exit status 7 (refused) means that the pod or the published port is down. It is not a pass.

| Step | Action | Pass |
| --- | --- | --- |
| 1 | Make the call | `409` (identity accepted, request unknown). `403` is a failure |
| 2 | `podman logs proxy-under-test` | The first field is the address of the agent machine, not an address of the bridge |
| 3 | Call from the third machine with the same certificate | `403`, and the log shows the address of the third machine |
| 4 | From a container on the same test network, outside the pod, make the call to the pod address without a certificate, then with the test certificate. Run `curl` from the nginx image, with `--connect-to broker.example.test:8443:<pod address>:8443`, so that the name in the certificate matches | `400`, then `403` |
| 5 | Add the persistent forward rule for port 8443, then call from the agent machine and from the third machine | `409` for the agent. No connection for the third machine |
| 6 | `podman run --rm --network broker-test --entrypoint python localhost/privilege-broker:current -c "import socket; socket.create_connection(('<pod address>', 8940), 3)"` | Connection refused |
| 7 | On the host, connect to port 8940 on `127.0.0.1` and on the pod address | Both refused |
| 8 | Run `readlink /proc/self/ns/net /proc/self/ns/ipc /proc/self/ns/uts` with `podman exec` in each of the two containers | The `net` values are equal. The `ipc` and `uts` values are different |
| 9 | From the agent machine, send `POST /v1/broker/enrollments` to port 443, then to port 8443 with and without the test certificate. Run the enrollment command above. Open `https://broker.example.test/v1/broker/enroll/ENROLLMENT_ID`, enroll a passkey, then sign in at `https://broker.example.test/` | `404`, `404` and `400` for the three calls. Then an `enrollment_id`, `Passkey enrolled.` and the console |
| 10 | Create a request from the agent machine as in the guide and approve it in the browser. Read it with the agent certificate | `Approval recorded`, then the status `approved` |
| 11 | Run the command for the public lease key | The key that belongs to the test lease key |
| 12 | `podman exec broker-under-test privilege-broker-state ready` and `podman healthcheck run broker-under-test` | Exit status 0 |
| 13 | Restart each container, then the pod. Repeat step 1 and the calls of step 5 after each restart, without a change of the rule. First wait until `privilege-broker-state ready` exits with 0. The pod address can change | `409` for the agent each time. No connection for the third machine |
| 14 | Reload the firewall, if the host has a service for this. Reboot the host and start the pod. Repeat the calls of step 5 without a command for the rule | As in step 13 |
| 15 | With the certificate, send forged `X-Pve-Broker-Mtls-Identity` and `X-Pve-Broker-Mtls-Source-Ip` headers: from the agent machine with other values, from the third machine (rule removed for this step only) with the values of the agent | `409` for the agent. `403` for the third machine |
| 16 | Read the test notification server after the request of step 10 | One approval notification |
| 17 | Observe: connect to port 8443 from the broker host and from a container on another network, and over IPv6 (host address and `::1`) | No pass condition. Record the address in the proxy log, or if the connection is refused or hangs |
| 18 | Stop the broker and make the call | A proxy error, no other answer |

### Result of the first run

Task 1.1 is not complete. The run used three virtual machines with Debian 13.8, rootful Podman 5.4.2, netavark 1.14.0 with nftables and no firewalld, the released image 0.17.0 and nginx 1.30.9. A second tester repeated 15 of the 18 steps, and read only the logs for steps 9, 10 and 16.

- **Passed:** steps 1 to 8, 11, 13 to 16 and 18. Packet captures showed that the published port keeps the source address.
- **Partly run:** in step 9 the three refusals and the `enrollment_id`, in step 10 the request, its status and the approval page. The passkey enrollment, the sign-in and the approval were **not run**. A safety check of the test machine refused the command for them.
- **Failed as it was written:** in step 12, `podman healthcheck run` reported that the image has no health check. `ready` passed. The health command above corrects this; it passed in the pod.
- **Observed in step 17:** the host loopback and the pod address show the gateway address of the bridge, and the address of the host shows itself. A container on another network gets no connection. A container on the network of the pod connects with its own address, also with the rule. IPv6 is refused.

The fixed bridge name and subnet were tested only for the creation of a network, not in the full test. The released bridge, other Podman versions, the iptables driver and a router or switch in front of the host were not tested. The next run must use the commands of this page and all steps.

The updater is not part of this test, because it needs the unit files of the sample. The acceptance with those files (task 3.1) starts from an installed older release: install the pod as systemd units, run `privilege-broker-updater doctor` and `check`, approve and `apply` a newer release, then repeat steps 1, 8 and the calls of step 5.

Record the Podman version, the network backend, the firewall driver, whether firewalld runs, the firewall rule and the results in Issue 289, without real addresses or names. Remove the pod, the network, the firewall rule and the test keys after the test.

## Refusal tests

These run in CI without containers.

- The extractor refuses these peers: `192.0.2.5`, `0.0.0.0`, `::`, `::ffff:127.0.0.1`, `127.0.0.2` and no peer. This applies to PVE and UniFi agent routes, the routes of PVE executors, the read lane (a separate server with its own test) and the UniFi operator routes.
- `client_address_key` ignores the header for a connection without a peer address, also with the setting on.
- The start fails when a source in `PVE_BROKER_MTLS_CLIENTS_JSON`, `PVE_BROKER_EXECUTORS_JSON`, `PVE_READ_CLIENTS_JSON` or the UniFi policy is `0.0.0.0/0`, `::/0` or another range.
- `X-Forwarded-For` does not change the peer: the entry point keeps `--no-proxy-headers`.
- The sample pod shares only the network namespace, publishes only ports 443 and 8443, and has only the broker and the proxy as application containers.

## Risks / Rollback

- A deployer adds a container to the pod. The documentation states that each member can act as each agent. The broker cannot detect it.
- A deployer keeps only INPUT rules in the firewall. Port 8443 is then open to other callers. The documentation gives the forward rule and a check from another machine.
- A deployer lists the bridge address after an address translation. The documentation forbids this and step 2 detects it. The broker cannot detect it.
- A move to the pod keeps a notification URL on the host loopback. Delivery then fails while the service starts. The documentation says to change the URL and to check one delivery.
- A later Podman or network change starts to translate addresses. Agents then get `403`.
- On Debian 13 with AppArmor and no new privileges, the broker exits with status 1 at a normal stop, and systemd then shows the unit as `failed`. The same occurs with host networking, so the pod is not the cause. It needs its own issue.
- Rollback: stop the pod, restore the earlier firewall rules, start the host network unit of the earlier sample and start the proxy with host networking. The database, keys and settings do not change. The only source change (no peer is not loopback) needs no rollback step.

## Maintainer decisions

| Decision | Recommendation |
| --- | --- |
| Which option | Option 1, only after the test passes |
| Owner of the namespace | A pod, not the broker container or the proxy container |
| Default sample | Keep host networking and loopback only. Add the pod as a second sample |
| Supported proxies in the pod | nginx. Caddy only after its own test. Traefik is not supported |
| Not supported in the pod arrangement | Read lane, `/metrics` from the host, a notification URL on the host loopback, agents on the broker host, IPv6 |
| Metrics in the pod arrangement | Not in this change. Make a separate issue if a user needs it. Do not add a scraper to the pod |
| Trust in the TLS proxy | Accept it, as today. Document for all deployments the effect on approvals and, with admin management on, on admin changes |
| Podman version | Pod sample with the updater: 5.0 or later, and state the tested version. Present sample: 4.8 or later |
| `UVICORN_UDS` and `UVICORN_FD` | Do not add a start refusal. Treat no peer as untrusted and document that they are not supported |
| Test fails on the source address | Keep the address binding. Do not add a trusted range or a translated address. Revise the design |
| When to close Issue 289 | After the test result and the released documentation, not after this design |

## Open Questions

- Does a published port of a rootful bridge pod keep the IPv4 source address on the supported Podman versions? Yes for Podman 5.4.2 with netavark 1.14.0 and nftables. Other versions and the iptables driver are not tested.
- Can the Quadlet pod unit of Podman 5.0 or later set `--share net`? Yes with `PodmanArgs=--share net` on Podman 5.4.2: the pod shared only the network namespace. Task 2.2 must check it with both containers.
- Does the updater work with a container that is a member of a pod? The source ignores the pod option in the settings check. The acceptance with the unit files answers the rest.
- Which proxy does the reporter of Issue 289 use, and can it join a dedicated pod? Option 1 does not serve Traefik or a shared proxy that cannot.
