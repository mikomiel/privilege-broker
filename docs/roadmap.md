# Roadmap

This page shows the direction of the project. It has no dates and no promises,
and the order can change. The
[open issues](https://github.com/mikomiel/privilege-broker/issues) have the
details.

## Now

These items are in work. A part that is on `main` is not always in a release.

- Proxmox VE operations without SSH: an API-only executor on each node asks the
  broker for approved work ([#396](https://github.com/mikomiel/privilege-broker/issues/396)),
  and broker `pull` mode pairs with a direct-mTLS stdio Go MCP server
  ([#397](https://github.com/mikomiel/privilege-broker/issues/397)). The broker
  routes and an offline core are on `main`. No released part creates such a
  request yet.
- Clearer failure outcomes in the MCP server, so that an agent knows when it must
  not repeat a call
  ([#102](https://github.com/mikomiel/privilege-broker/issues/102)).
- Raise the minimum Python to 3.13, the default of Debian 13, drop 3.11 and
  3.12, and support 3.14. A host with an older Python then stays on an earlier
  release
  ([#441](https://github.com/mikomiel/privilege-broker/issues/441)).
- Fix container-stop exit handling under Debian 13 AppArmor
  ([#477](https://github.com/mikomiel/privilege-broker/issues/477)).

## Next

- Complete the node installation guide and samples
  ([#133](https://github.com/mikomiel/privilege-broker/issues/133)).

## Later

These items are parked until Wave 1 pull execution is verified in runtime and
the legacy SSH execution path is retired.

- Let a node check the passkey approval itself: an **optional, opt-in
  enhancement** (never required for ordinary operation). A design and prototypes
  exist. No released code does this yet
  ([#141](https://github.com/mikomiel/privilege-broker/issues/141)).
- Diagnostic reads without an approval and a Read MCP server. The service for
  metadata exists on `main`
  ([#398](https://github.com/mikomiel/privilege-broker/issues/398),
  [#399](https://github.com/mikomiel/privilege-broker/issues/399)).
- More typed operations, including virtual machines
  ([#400](https://github.com/mikomiel/privilege-broker/issues/400),
  [#401](https://github.com/mikomiel/privilege-broker/issues/401),
  [#402](https://github.com/mikomiel/privilege-broker/issues/402),
  [#403](https://github.com/mikomiel/privilege-broker/issues/403)).
- Make updates simpler; the existing updater is feature-frozen for now
  ([#327](https://github.com/mikomiel/privilege-broker/issues/327)).
- Optional TLS proxy design in a sibling container
  ([#432](https://github.com/mikomiel/privilege-broker/pull/432)).
- Update the broker through its own approval page
  ([#142](https://github.com/mikomiel/privilege-broker/issues/142)).
- Change the target policy through a passkey approval
  ([#143](https://github.com/mikomiel/privilege-broker/issues/143)).
- Approve high-impact operations on a Proxmox VE node
  ([#404](https://github.com/mikomiel/privilege-broker/issues/404)).
- Run one registered Ansible operation through an isolated runner
  ([#144](https://github.com/mikomiel/privilege-broker/issues/144)).
- Create and rotate generated secrets
  ([#157](https://github.com/mikomiel/privilege-broker/issues/157)).
- Plan the move to new signature algorithms
  ([#96](https://github.com/mikomiel/privilege-broker/issues/96)).

## Ideas

These areas could use the same approval. Nothing is decided. A comment on your use
case helps to choose.

- Container rollback to a snapshot
  ([#278](https://github.com/mikomiel/privilege-broker/issues/278)).
- DNS records
  ([#279](https://github.com/mikomiel/privilege-broker/issues/279)).
- Exposure of a service at the reverse proxy
  ([#280](https://github.com/mikomiel/privilege-broker/issues/280)).
- VPN membership and access rules
  ([#281](https://github.com/mikomiel/privilege-broker/issues/281)).
- PostgreSQL restore and removal
  ([#282](https://github.com/mikomiel/privilege-broker/issues/282)).
- Releases and branch protection
  ([#283](https://github.com/mikomiel/privilege-broker/issues/283)).
- Cloud servers and their firewall
  ([#284](https://github.com/mikomiel/privilege-broker/issues/284)).

## Not planned

These entries have no open issue.

- Automatic approval by a language model.
- Standing permissions that work without a person.
- Automatic update of the image from a tag that can move.
