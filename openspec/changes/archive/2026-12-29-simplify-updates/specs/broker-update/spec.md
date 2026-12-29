## ADDED Requirements

### Requirement: Approval command needs root and a terminal
The updater MUST accept `approve X.Y.Z` only from root on a terminal, and MUST refuse a version that is older than the running one. The terminal check prevents an accidental approval. The documentation MUST NOT describe it as a protection against a root process.

#### Scenario: No terminal
- **WHEN** a timer or a script without a terminal runs `approve`
- **THEN** the updater refuses it and writes nothing

#### Scenario: Another account
- **WHEN** an account other than root runs `approve`
- **THEN** the updater refuses it and writes nothing

#### Scenario: Older version
- **WHEN** the version is older than the running one
- **THEN** the updater refuses it and writes nothing

### Requirement: Approval attests the digest of exactly this version
`approve` MUST take the digest from a signed statement that `cosign` verified for the version tag with the release identity of exactly that version, or from `--digest`. It MUST verify the attestation of the digest before it pulls the image or writes the consent.

#### Scenario: One digest
- **WHEN** the verified statements name exactly one digest
- **THEN** the updater uses it, and the person copies no digest

#### Scenario: No single digest
- **WHEN** the verified statements name no digest or more than one, and `--digest` is absent
- **THEN** the updater refuses, writes nothing and asks for `--digest`

#### Scenario: Wrong attestation
- **WHEN** the digest has no valid attestation for this version
- **THEN** the updater writes nothing, and the earlier version stays in service

#### Scenario: Second source differs
- **WHEN** `--digest` differs from the one digest of the signed statement
- **THEN** the updater refuses it and writes nothing

#### Scenario: Digest had its attempt
- **WHEN** the updater already tried this digest without success
- **THEN** `approve` writes nothing and names the command for another attempt

### Requirement: Consent is written only after a confirmation
Before the confirmation, `approve` MUST show the running version, the new version, the link to the release notes and the schema change, or say that the schema change is not known. After the confirmation it MUST write the consent file atomically, owned by root, in the present format.

#### Scenario: Person declines
- **WHEN** the person does not confirm
- **THEN** the consent file, the service and its tags stay unchanged

#### Scenario: Write is interrupted
- **WHEN** the command stops during the write
- **THEN** the consent file has the complete old line or the complete new line

### Requirement: Approval starts the update and reports its result
Without `--later`, `approve` MUST start the updater unit, wait for it and report from the running release whether the approved version runs.

#### Scenario: Immediate update
- **WHEN** the person confirms
- **THEN** the updater runs through its unit, and `approve` reports the version that runs after it

#### Scenario: Update waits for work in progress
- **WHEN** the unit ends with success but the earlier version still runs
- **THEN** `approve` does not report an update, and says that the consent stays for a later run

#### Scenario: Version does not start
- **WHEN** the new version fails its trial
- **THEN** the earlier version runs again, and `approve` reports a failure

#### Scenario: Later
- **WHEN** the person adds `--later`
- **THEN** the updater writes the consent and leaves the start to the timer

### Requirement: Approval checks the lease key and the worker after the update
After a successful update, `approve` MUST say whether the public lease key is unchanged. If a worker called the earlier version in the last minutes, it MUST wait a bounded time for a call of a worker to the new version, and say whether it came. The result MUST NOT change the status of the update. The data MUST NOT contain a secret or an identity.

#### Scenario: Lease key changed
- **WHEN** the fingerprint of the public lease key differs after the update
- **THEN** `approve` warns, names both fingerprints and what to correct, and ends with status 0

#### Scenario: Worker does not call
- **WHEN** no worker calls the new version within the limit
- **THEN** `approve` says so and where to look, and ends with status 0

#### Scenario: Version without the data
- **WHEN** one of the versions gives no usable data
- **THEN** `approve` says once that nothing was checked, and ends with status 0

### Requirement: Settings check of an image
`privilege-broker-state check-config` MUST use the same settings code as the service start. It MUST NOT open a database, use the network or print the value of a setting.

#### Scenario: Valid settings
- **WHEN** the start would accept the settings and the policy
- **THEN** the command ends with status 0 without a database

#### Scenario: Invalid setting
- **WHEN** the start would refuse a setting or the policy
- **THEN** the command fails and names what to correct, without its value

### Requirement: New settings are checked before the service closes
Before it closes the service, the updater MUST run `check-config` of the new image with the settings and volumes that the new container will get.

#### Scenario: Invalid setting for the new version
- **WHEN** the check fails
- **THEN** the updater does not close or stop the service, reports a failure and does not count an attempt of the digest

#### Scenario: Unit change that no container has yet
- **WHEN** the settings source of the check cannot include a change of the unit that is not yet applied
- **THEN** the documentation says so, and the closed trial still returns to the earlier version

#### Scenario: Image without the check
- **WHEN** the new image does not have `check-config`
- **THEN** the updater says that the check did not run, and continues to the closed trial

### Requirement: Image reports the schema steps
`privilege-broker-state schema --database FILE` MUST print the schema step of the database and the step that the image knows, and MUST NOT change the database.

#### Scenario: Older database
- **WHEN** the image knows a later step than the database has
- **THEN** the command prints both, and the database stays unchanged

#### Scenario: Newer database
- **WHEN** the database has a later step than the image knows
- **THEN** the command still prints both, and changes nothing

### Requirement: Diagnosis changes nothing
`privilege-broker-updater doctor` MUST check Podman, `cosign`, the unit, the tag, the database path, the token for `/ready`, the free space and the permissions. It MUST print one exact correction for each failure and MUST NOT change a file, image, tag or unit.

#### Scenario: Several failures
- **WHEN** more than one check fails
- **THEN** the command prints a correction for each one, changes nothing and ends with a failure

#### Scenario: Ready host
- **WHEN** every check passes
- **THEN** the command ends with status 0

### Requirement: First installation has the layout of the updater
The first installation guide MUST use the sample systemd unit and the local image tag, MUST set the monitoring token that `/ready` needs, and MUST tell how to move an existing `podman run` installation.

#### Scenario: New installation
- **WHEN** a person followed the first installation guide and installed the updater
- **THEN** `apply` needs no later change of the service definition or its settings

#### Scenario: Existing installation
- **WHEN** a person moves a `podman run` installation with the guide
- **THEN** the service keeps its database, keys and settings

### Requirement: Release notes name the digest
The release workflow MUST write the digest of the release image into the release notes before it publishes the release.

#### Scenario: Comparison with a second source
- **WHEN** a person opens the notes of a release
- **THEN** they find the digest to give to `approve --digest`

#### Scenario: Release run is repeated
- **WHEN** a failed release run is run again
- **THEN** the published notes name the digest once
