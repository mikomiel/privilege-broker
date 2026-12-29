## Why

The updater already verifies, backs up, tries and returns. The work around it is still manual: a person copies a digest from a workflow summary into a file, a new installation does not have the layout that `apply` needs, and an invalid setting of a new version costs a stop and a return. A normal update must be one decision: "install version X.Y.Z".

This change is phase 1 of [issue #327](https://github.com/mikomiel/privilege-broker/issues/327), for the approval service only.

## What Changes

- `privilege-broker-updater approve X.Y.Z`: root in a terminal gives the consent. The updater finds and attests the digest, shows the change, asks, writes the consent file and starts the update. `--later` leaves the start to the timer, and `--digest` compares with a second source.
- `privilege-broker-updater doctor`: it changes nothing and prints one exact correction for each failure.
- `privilege-broker-state check-config`: the settings check of the service start, without a database or the network. The updater runs it with the new image before it closes the service.
- `privilege-broker-state schema --database FILE`: the schema step of the database and the step that the image knows.
- The first installation uses the sample Quadlet unit and the local tag, with a short section to move an existing `podman run` installation.
- The release notes name the image digest.

## Capabilities

### New Capabilities

None.

### Modified Capabilities

- `broker-update`: adds the approval command, the settings check, the schema report, the diagnosis, the installation layout and the digest in the release notes. The present requirements do not change.

## Impact

It changes the updater, the state command, the reading of the service settings, the first installation and updater guides, and the release workflow. It adds no Python dependency, schema step or consent format. A person merges the workflow change.

Unchanged: the attestation is always checked and no option turns it off, the updater does not replace itself, and the manual upgrade and recovery stay possible without the broker and the updater.

Not in scope, each for a later change:

- phase 2: the visible versions, the notice of a newer release and the version rule
- phase 3: updates of the worker, the bridge, the MCP server, the dispatcher and the updater
- phase 4: the CI trial from the previous public release, the check after an update and the passkey consent ([#141](https://github.com/mikomiel/privilege-broker/issues/141), [#142](https://github.com/mikomiel/privilege-broker/issues/142))
- an update without a decision of a person, Docker, Kubernetes, more than one broker host, or any deployment or release.
