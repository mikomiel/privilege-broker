# privilege-broker

[![CI](https://github.com/mikomiel/privilege-broker/actions/workflows/ci.yml/badge.svg)](https://github.com/mikomiel/privilege-broker/actions/workflows/ci.yml)
[![License](https://img.shields.io/github/license/mikomiel/privilege-broker)](LICENSE)

privilege-broker lets an AI agent ask for one exact action in your home lab, for
example "restart container 101". You see that action on a web page. You approve
it with a passkey, a sign-in key that your device or security key holds, or you
deny it. A denial needs no passkey. In the recommended setup, the agent holds no
infrastructure credential and gets no shell.
It works with Proxmox VE containers and, optionally, UniFi firewall changes.

## One example

Three parts do the work:

- The **broker** is a web service. It stores each request, shows you the approval
  page and signs the permission.
- The **worker** is a program on the agent's side, in its own account. It fetches
  the permission and connects to the node.
- The **dispatcher** is a program on each Proxmox VE node. It checks the
  permission and runs the command.

Your policy file permits a restart of container 101.

1. The agent calls the tool `pve_mutation_request` with `ct.reboot`, 101 and a
   reason. It gets the tool through MCP (Model Context Protocol), a common way to
   give tools to AI agents.
2. The broker checks the policy, stores the request and returns a link to the
   approval page. The agent gives you the link, and the broker can send it to
   Discord, ntfy or an Apprise API server.
3. The page shows the container, the action and the reason, marked as not
   verified. You have 5 minutes to decide. **After an approval, nothing has run
   yet.** The approval permits one run. It is not proof that something ran.
4. The worker gets a signed permission (a lease) and a short-lived SSH
   certificate from the broker, and connects to the node. If it does not fetch
   them in time, the approval expires.
5. On the node, the dispatcher checks the signature and the node's copy of the
   policy, never runs a used permission again, and runs `pct reboot 101` through
   `sudo`.
6. The agent calls `pve_mutation_status` and gets for example `succeeded`,
   `failed` or `unknown`. It must not repeat an `unknown` request, because the
   restart may have happened.

**What the node trusts:** it checks the broker's signature, not your passkey. A
person who controls the broker and its keys can run each action that the node's
own policy copy permits.
[Issue #141](https://github.com/mikomiel/privilege-broker/issues/141) is the plan
to change this.

![Approval page for a pending restart of demo container 7001, with the action, the agent's unverified reason, its verified identity and the buttons "Approve with passkey" and "Deny"](docs/images/approval-page.png)

## Do you need it?

You probably do, if an agent or a script works on your home lab, you want to
decide on each change before it happens, you do not want to give it root SSH
access or a Proxmox API token, and you want a record of who approved what.

You probably do not, if:

- you are one person and you run all commands yourself;
- you need virtual machines, other actions or free shell commands;
- the agent must act while nobody is there to approve;
- a Proxmox VE API token with a limited role is enough (see below);
- you do not want to run a TLS proxy with client certificates.

With such a token, the agent can act at any time, and nobody asks you. Here, one
approval permits one action on one container, one time. If the token is enough,
use the token.

The operations that exist today:

| For | Operations |
| --- | --- |
| Proxmox VE containers (LXC) | `ct.start`, `ct.stop`, `ct.shutdown`, `ct.reboot`, `ct.snapshot`, `ct.snapshot_prune` (deletes old snapshots that the broker made) |
| UniFi firewall policies | `create`, `update`, `delete`, `reorder`, `policy_batch` |
| UniFi traffic matching lists | `traffic_list_create`, `traffic_list_update`, `traffic_list_delete` |

For UniFi, this project has the approval part only. The companion
[`mikomiel/unifi-agent-mcp`](https://github.com/mikomiel/unifi-agent-mcp)
repository provides the UniFi Network MCP server (`unifi-agent-mcp`) and
executor (`unifi-firewall-executor`) that apply approved changes
([UniFi firewall approvals](docs/configuration.md#unifi-firewall-approvals)).
This repository's built-in MCP server covers Proxmox VE only.

## Try it in a few minutes

You need Linux or macOS, Git, [uv](https://docs.astral.sh/uv/), Python 3.11 or
newer, `ssh-keygen` (OpenSSH client) and a browser on the same computer that can
make a passkey (fingerprint, PIN or security key). If the demo runs on a computer
that you reach over SSH, use `ssh -L 8765:localhost:8765`. The tests also need
`jq`; the demo does not.

```sh
git clone https://github.com/mikomiel/privilege-broker.git
cd privilege-broker
uv run --extra server python examples/demo.py
```

The first run downloads packages. The demo runs the real approval service on
localhost with made-up data: you enroll a passkey and decide on the approval page.
After an approval, the terminal shows the signed lease and the SSH certificate
with their limits. Nothing runs on any machine. Afterwards, delete the test
passkey if your passkey manager kept it.

## Run it for real

Start with the [first installation guide](docs/first-installation.md).

You need:

- a Proxmox VE node on which you can install a Python program and add an SSH
  service and `sudo` rules;
- a TLS proxy that checks client certificates, with an HTTPS host name for the
  approval page (this project includes no proxy and no certificates);
- your own keys, a policy file and a passkey;
- a Linux host or account for the worker, apart from the agent's account,
  because it holds credentials.

The container image is for `linux/amd64` and `linux/arm64`, the node guide for
Debian-based nodes, and the worker sample uses systemd. The MCP server has builds
for Linux and macOS on `amd64` and `arm64`. CI runs the Python tests on Linux only.

1. Start the approval service from the
   [container image](docs/configuration.md#container-image) or the
   [package](docs/configuration.md#approval-service), with your
   [policy](docs/configuration.md#target-policy) and keys.
2. Put your [TLS proxy](docs/configuration.md#frontend-trust-boundary) in front.
3. [Enroll your passkey](docs/configuration.md#enrollment-and-approval).
4. [Install the dispatcher](docs/node-installation.md) on each node.
5. Run the [worker](docs/configuration.md#worker-command), and connect the agent
   with the [bridge command](docs/configuration.md#bridge-command), the
   [MCP server](docs/configuration.md#mcp-server) and the
   [agent skill](skills/pve-approval/SKILL.md).

## Status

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
- The broker cannot take back an approval
  ([#200](https://github.com/mikomiel/privilege-broker/issues/200)).
- Only one node may execute the requests for a container
  ([#133](https://github.com/mikomiel/privilege-broker/issues/133)).
- There is no package on a package index, only
  [GitHub Releases](https://github.com/mikomiel/privilege-broker/releases).

## How it is built

The code is written mostly with AI agents. Each pull request gets an automated AI
review and CI. A merge needs green checks and an approval of the exact commit.
That approval comes from an AI reviewer (a GitHub App). For a merge by a person,
a maintainer can also approve.
No rule requires a person to read each line: the maintainer can delegate merges
of code to an agent session that did not write the change. Releases, workflows,
the review rules and security decisions always stay with a person
([complete list: review and merge](docs/maintenance/repository-standards.md#review-and-merge)).

The project has one maintainer, and support is best effort. The licence lets
others continue the project.

## Links

- [Architecture](docs/architecture.md), [configuration](docs/configuration.md),
  [database](docs/database.md), [upgrade](docs/upgrading.md),
  [updater](docs/updater.md), [component updates](docs/component-updates.md) and [releases](docs/releases.md); current
  requirements are in `openspec/specs/`.
- [Roadmap](docs/roadmap.md), [contributing](CONTRIBUTING.md),
  [code of conduct](CODE_OF_CONDUCT.md) and
  [private vulnerability reports](SECURITY.md).
- [AGPL-3.0-only](LICENSE): in short, if you change the broker and let others use
  it over a network, you must offer them the source of your version.
