# privilege-broker

[![CI](https://github.com/mikomiel/privilege-broker/actions/workflows/ci.yml/badge.svg)](https://github.com/mikomiel/privilege-broker/actions/workflows/ci.yml)
[![Latest release](https://img.shields.io/github/v/release/mikomiel/privilege-broker)](https://github.com/mikomiel/privilege-broker/releases/latest)
[![License](https://img.shields.io/github/license/mikomiel/privilege-broker)](LICENSE)
[![Container image](https://img.shields.io/badge/container-ghcr.io-blue)](https://github.com/mikomiel/privilege-broker/pkgs/container/privilege-broker)

**Your AI agent asks for one exact action on your infrastructure. You approve it
with a passkey, or you deny it.**

A self-hosted service for Proxmox VE containers and, optionally, UniFi firewall
changes. In the recommended setup, the agent holds no infrastructure credential
and gets no shell. A passkey is a sign-in key on your device or security key. A
denial needs no passkey.

![Approval page for a pending restart of demo container 7001, with the action, the agent's unverified reason, its verified identity and the buttons "Approve with passkey" and "Deny"](docs/images/approval-page.png)

[Try the demo](#try-it-in-a-few-minutes) | [Install](docs/first-installation.md) |
[Security and limits](#security-and-limits) | [Documentation](docs/README.md)

## Do you need it?

An agent with root SSH access or a broad API token can act at any time. Here, one
approval permits one action on one container, one time, and the broker records
who approved it. It fits if an agent or a script works on your home lab and you
want to decide on each change first. It does not fit if:

- you run all commands yourself;
- you need virtual machines, other actions or free shell commands;
- the agent must act while nobody is there to approve;
- a Proxmox VE API token with a limited role is enough (then use the token);
- you do not want to run a TLS proxy with client certificates.

## How it works

```mermaid
flowchart LR
    A[AI agent] -->|asks for one action| B[Broker]
    P[You and your passkey] -->|approve or deny| B
    B -->|signed permission| W[Worker]
    W -->|SSH| D[Dispatcher on the node]
    D -->|one command| C[Container]
```

The **broker** is a web service. The **worker** is a program on the agent's side,
in its own account. The **dispatcher** is a program on each Proxmox VE node. For
example, your policy file permits a restart of container 101:

1. The agent calls the MCP (Model Context Protocol) tool `pve_mutation_request`
   with `ct.reboot`, 101 and a reason. It gets a link to the approval page and
   gives it to you. The broker can also send it to Discord, ntfy or Apprise API.
2. You have 5 minutes to decide. The page marks the agent's reason as not
   verified. **After an approval, nothing has run yet.** The approval permits one
   run. It is not proof that something ran.
3. The worker gets a signed permission (a lease) and a short-lived SSH
   certificate. If it does not get them in time, the approval expires.
4. The dispatcher checks the signature and the node's own copy of the policy,
   never runs a used permission again, and runs `pct reboot 101` through `sudo`.
5. The agent calls `pve_mutation_status` and gets for example `succeeded`,
   `failed` or `unknown`. It must not repeat an `unknown` request, because the
   restart may have happened.

## Try it in a few minutes

You need Linux or macOS, Git, [uv](https://docs.astral.sh/uv/), Python 3.11 or
newer, `ssh-keygen` (OpenSSH client) and a browser on the same computer that can
make a passkey (fingerprint, PIN or security key). If the demo runs on a computer
that you reach over SSH, use `ssh -L 8765:localhost:8765`.

```sh
git clone https://github.com/mikomiel/privilege-broker.git
cd privilege-broker
uv run --extra server python examples/demo.py
```

The first run downloads packages. The demo runs the real approval service on
localhost with made-up data. You enroll a passkey and decide on the approval page.
After an approval, the terminal shows the signed lease and the SSH certificate
with their limits. Nothing runs on any machine. Afterwards, delete the test
passkey if your passkey manager kept it.

## What it supports

| For | Operations |
| --- | --- |
| Proxmox VE containers (LXC) | `ct.start`, `ct.stop`, `ct.shutdown`, `ct.reboot`, `ct.snapshot`, `ct.snapshot_prune` (deletes old snapshots that the broker made) |
| UniFi firewall policies | `create`, `update`, `delete`, `reorder`, `policy_batch` |
| UniFi traffic matching lists | `traffic_list_create`, `traffic_list_update`, `traffic_list_delete` |

- For UniFi, this project has the approval part only. The companion
  [`mikomiel/unifi-agent-mcp`](https://github.com/mikomiel/unifi-agent-mcp)
  repository provides the UniFi Network MCP server (`unifi-agent-mcp`) and the
  executor (`unifi-firewall-executor`) that applies approved changes
  ([UniFi firewall approvals](docs/configuration.md#unifi-firewall-approvals)).
  The MCP server in this repository covers Proxmox VE only.
- A signed-in admin can [withdraw an approval](docs/configuration.md#withdraw-an-approval)
  until it is picked up. Sensitive operations, such as a restart or a stop, first
  [wait 15 seconds](docs/configuration.md#hold-after-an-approval) by default.
- A separate [read lane](docs/configuration.md#read-lane) serves typed, read-only
  metadata without an approval. It is not tested with a real Proxmox VE API.

## Run it for real

Start with the [first installation guide](docs/first-installation.md). You need:

- a Proxmox VE node on which you can install a Python program and add an SSH
  service and `sudo` rules;
- a TLS proxy on the broker host that checks client certificates, with an HTTPS
  host name for the approval page (this project includes no proxy and no
  certificates);
- your own keys, a policy file and a passkey;
- a Linux host or account for the worker, apart from the agent's account,
  because it holds credentials.

The container image is for `linux/amd64` and `linux/arm64`. The node guide is for
Debian-based nodes, and the worker sample uses systemd. The MCP server has builds
for Linux and macOS on `amd64` and `arm64`. CI runs the Python tests on Linux only.

The guide starts the approval service and its TLS proxy, enrolls your passkey and
connects one node. Then give your agent the
[MCP server](docs/configuration.md#mcp-server) and the
[agent skill](skills/pve-approval/SKILL.md).

## Security and limits

**What the node trusts:** it checks the broker's signature, not your passkey. A
person who controls the broker and its keys can run each action that the node's
own policy copy permits.
[Issue #141](https://github.com/mikomiel/privilege-broker/issues/141) is the plan
to change this. Report a vulnerability through the private route in
[SECURITY.md](SECURITY.md).

This is an early release, and a 0.x version can contain breaking changes. Read
the [known limits](docs/architecture.md#known-limits) and the
[security policy](SECURITY.md) before you rely on it.

- No independent security audit of this code has been done.
- No test contacts a real Proxmox VE node, and this repository does not show that
  a deployment works.
- Passkey tests use software or virtual authenticators, and CI opens the pages
  only in Chromium. A physical passkey or another browser may not work.
- The broker does not observe what runs or check the container. A result is what
  the node and the worker report, and it is not verified.
- After an approval is picked up, you cannot take it back. `ct.start`,
  `ct.snapshot` and some UniFi changes
  [have no waiting time](docs/configuration.md#hold-after-an-approval), so the
  pickup can be fast.
- Only one node may execute the requests for a container
  ([#133](https://github.com/mikomiel/privilege-broker/issues/133)).
- There is no package on a package index, only
  [GitHub Releases](https://github.com/mikomiel/privilege-broker/releases) and the
  container image.

## How it is built

The code is written mostly with AI agents. Each pull request needs green CI and an
approval, normally from an AI reviewer (a GitHub App). No rule requires a person
to read each line: the maintainer can delegate merges of code to an agent session
that did not write the change. Releases, workflows, the review rules and security
decisions always stay with a person
([review and merge](docs/maintenance/repository-standards.md#review-and-merge)).

The project has one maintainer, and support is best effort. The licence lets
others continue the project.

Ask a question or share an idea in
[Discussions](https://github.com/mikomiel/privilege-broker/discussions). Report a
vulnerability only through the private route in [SECURITY.md](SECURITY.md).

See also [contributing](CONTRIBUTING.md), the [code of conduct](CODE_OF_CONDUCT.md)
and the [roadmap](docs/roadmap.md). Licence: [AGPL-3.0-only](LICENSE). In short,
if you change the broker and let others use it over a network, you must offer
them the source of your version.
