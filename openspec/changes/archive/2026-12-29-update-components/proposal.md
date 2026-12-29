## Why

The updater covers only the approval service. The worker, the bridge, the MCP server and the dispatcher each have manual steps. A pip run changes the installed files in place, so there is no earlier version to return to, and a node needs wheels from a build machine. The updater itself has no update command.

This change is phase 3 of [issue #327](https://github.com/mikomiel/privilege-broker/issues/327). It also does a part of [issue #133](https://github.com/mikomiel/privilege-broker/issues/133): the guide to replace a dispatcher and keep its record of used leases.

## What Changes

- A release file with the wheels of the package and its dependencies for all supported Python versions, one for each processor architecture.
- `privilege-broker-updater upgrade X.Y.Z`: root in a terminal updates the components of this host, with the attestation check, a check before the switch and an automatic return.
- `privilege-broker-updater return`: root in a terminal goes back to the version that is still installed.
- `privilege-broker-updater self-upgrade X.Y.Z`: the installed updater verifies and installs another version of itself.
- Each version has its own directory. The present path `/usr/local/lib/privilege-broker` becomes a link to one of them.

## Capabilities

### New Capabilities

- `component-update`: the update of the worker, the bridge, the MCP server, the dispatcher and the updater on their hosts.

### Modified Capabilities

- `broker-update`: the updater may now replace itself, but only in a separate command of a person. An update of the approval service still never does this, and does not change.

## Impact

It changes the updater, the worker and dispatcher commands (a check option), the release workflow, and the installation guides. It adds no Python dependency, network listener or credential. A person merges the workflow change.

Not in scope:

- an update of several hosts from one place, or a consent that travels between hosts
- the UniFi executor, which the deployment owns
- the settings, sudo rules, SSH files, policy and wrapper scripts of a host
- a passkey consent ([#142](https://github.com/mikomiel/privilege-broker/issues/142)), macOS for the Python components, and Linux without glibc
- any deployment or release.
