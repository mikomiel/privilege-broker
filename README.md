# privilege-broker

[![CI](https://github.com/mikomiel/privilege-broker/actions/workflows/ci.yml/badge.svg)](https://github.com/mikomiel/privilege-broker/actions/workflows/ci.yml)
[![License](https://img.shields.io/github/license/mikomiel/privilege-broker)](LICENSE)

Human-approved typed operations for AI agents, with Proxmox VE as the first integration.

For operators who want agents to request bounded actions without receiving a
general shell or infrastructure-wide credentials.

**Status: early PVE release.** The package includes a SQLite-backed
WebAuthn service, passkey UI, server-owned Discord or ntfy notifications, restricted
SSH certificate signing, the agent-side bridge, client and worker, and the
target-side typed dispatcher with a durable SQLite claim store and
policy-bounded snapshot pruning. The generic execution-outcome API is not
included yet.
[GitHub Releases](https://github.com/mikomiel/privilege-broker/releases) carries
the tagged source. Live deployment acceptance requires separate evidence.

The extracted source can:

- Load a versioned PVE target policy and reject unknown actions or malformed grants.
- Bind canonical requests to authenticated identity and execution arguments.
- Sign and verify short-lived, single-dispatch capability leases.
- Require a real passkey ceremony before releasing authorization to the same authenticated agent.
- Sign a one-time-fetch SSH certificate with fixed principal, dispatcher and explicit source restriction.
- Notify an operator without treating delivery or approval as execution success.
- Create agent-side requests with private ephemeral keys and atomic pending-file publication.
- Poll approvals with safe error summaries and bounded SSH capture, without treating approval as execution.
- Dispatch on the target node through a fixed-argv typed dispatcher that claims each lease once in a durable SQLite store.

The optional UniFi provider binds a passkey approval to a typed firewall
policy, zone-pair ordering, or traffic-matching-list proposal and supplies a
signed, single-use grant to its executor.
See [UniFi configuration](docs/configuration.md#unifi-firewall-approvals).

## Install

A release publishes a container image for `linux/amd64` and `linux/arm64`.
Replace `X.Y.Z` with a version from
[GitHub Releases](https://github.com/mikomiel/privilege-broker/releases):

```sh
docker pull ghcr.io/mikomiel/privilege-broker:X.Y.Z
```

To verify that this repository built the image, run:

```sh
gh attestation verify oci://ghcr.io/mikomiel/privilege-broker:X.Y.Z --repo mikomiel/privilege-broker
```

Pin the digest in a deployment. See
[container image](docs/configuration.md#container-image) for how the image runs.

### Install the package

To install from source instead, run these commands in a clone of this repository:

```sh
uv build
uv venv /tmp/privilege-broker-venv
uv pip install --python /tmp/privilege-broker-venv/bin/python dist/*.whl
cd /tmp
/tmp/privilege-broker-venv/bin/python -I -m privilege_broker.pve.dispatcher --help
```

The second interpreter invocation runs outside the checkout with `-I`, so the
source tree cannot shadow the installed wheel.

This installs the worker, the bridge and the dispatcher. To run the approval
service without the container image, install the wheel with its `server` extra:

```sh
uv pip install --python /tmp/privilege-broker-venv/bin/python "$(echo dist/*.whl)[server]"
```

The wheel is self-contained Python with explicit configuration: no private
path, host name, credential or service is required to install it or to read the
dispatcher help. See [supported interfaces](docs/architecture.md#supported-interfaces)
for the complete surface and its known limits.

## Try the local example

With Python 3.11+ and uv, from a clone of this repository:

```sh
uv sync --frozen
uv run python examples/pve_authorization.py
```

Expected output:

```text
PVE authorization example verified; no operation executed
```

The example uses ephemeral keys in memory and synthetic data. It performs no
network access, passkey approval, certificate signing or PVE operation.
It is a library demonstration, not an authorization service.

## Documentation

Read [architecture and extraction status](docs/architecture.md),
[configuration](docs/configuration.md), [upgrade](docs/upgrading.md),
[broker database](docs/database.md),
[updater](docs/updater.md) (for release 0.10.0 or later),
[repository tooling](docs/maintenance/repository-standards.md)
and [the release process](docs/releases.md).
The [GitHub issue backlog](https://github.com/mikomiel/privilege-broker/issues)
tracks remaining repository work. The specifications under `openspec/specs/`
state the current requirements, and the archived changes under
`openspec/changes/archive/` record the designs that led to them.
See [configuration](docs/configuration.md#approval-service) for the explicit
service factory and its TLS-frontend requirements. This is not a production-ready
executor; local tests do not establish live deployment acceptance.

## Contributing

Use GitHub Issues and focused PRs. Read [CONTRIBUTING.md](CONTRIBUTING.md),
[AGENTS.md](AGENTS.md) and [CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md).
Report vulnerabilities through the private route in [SECURITY.md](SECURITY.md).

## License

[GNU Affero General Public License v3.0 only](LICENSE)
(`SPDX-License-Identifier: AGPL-3.0-only`). Copyright belongs to the project
copyright holders; contributions are accepted under the same licence.
Network deployments must offer the corresponding source of the version they
run, including modifications where the licence requires them.
