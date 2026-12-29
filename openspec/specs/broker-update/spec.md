# broker-update Specification

## Purpose

Install an approved and attested release of the broker on its own host, and return to the earlier release when the new one does not pass its trial.

## Requirements

### Requirement: Only an approved and newer release is installed
The updater MUST install only the version and digest that its source of consent names. It MUST refuse another image name, a missing digest, a version that is not newer, and a consent file that an account other than root can change.

#### Scenario: Approved version runs
- **WHEN** the running version and digest are the approved ones
- **THEN** the updater changes nothing and reports success

#### Scenario: Older version
- **WHEN** the consent names a version that is older than the running one
- **THEN** the updater refuses it and changes nothing

#### Scenario: Same version with another digest
- **WHEN** the consent names the running version with another digest
- **THEN** the updater refuses it and changes nothing

#### Scenario: File that another account can change
- **WHEN** an account other than root owns the consent file or can write to it
- **THEN** the updater refuses it and changes nothing

### Requirement: Attestation names the release workflow and the version
Before it pulls an image, the updater MUST verify an attestation for the digest that the release workflow of the product made for the tag of the approved version. It MUST NOT need a GitHub account. It MUST NOT have an option that skips or changes this check.

#### Scenario: Digest of another release
- **WHEN** the digest has a valid attestation for another version tag
- **THEN** the updater refuses it and does not pull the image

#### Scenario: Another workflow
- **WHEN** another workflow or repository made the attestation
- **THEN** the updater refuses it and does not pull the image

#### Scenario: Verification is not possible
- **WHEN** the registry or the trust root does not answer
- **THEN** the updater changes nothing and reports a failure

### Requirement: Check mode changes nothing
The updater MUST have a mode that reads the consent, compares the version, verifies the attestation and reports. This mode MUST NOT pull an image or change the service, its database or its tags.

#### Scenario: Update is available
- **WHEN** the check finds a valid newer release
- **THEN** it reports both versions with a special status, and the service does not change

### Requirement: Closed service takes no work
While a closed file exists, the service MUST refuse every call except its authenticated monitoring pages. The state MUST stay after a restart. The updater MUST NOT open a service that it did not close, and MUST report a closed service as a failure.

#### Scenario: Decision on a closed service
- **WHEN** an operator sends a passkey approval to a closed service
- **THEN** the service replies with 503 and stores nothing

#### Scenario: Restart while closed
- **WHEN** a closed service restarts
- **THEN** it still refuses the calls until the file is removed

#### Scenario: Person closed the service
- **WHEN** a person closed the service before or during an update
- **THEN** the updater does not open it, and reports a failure at the next run

### Requirement: Work in progress delays an update
The updater MUST check for work in progress before it closes the service, and MUST NOT start the exchange while a decision, a pickup or a grant is before its deadline. A request that arrives after this check can expire while the service is closed. A case whose deadline is over MUST NOT delay an update.

#### Scenario: Pending request
- **WHEN** a request waits for a decision
- **THEN** the updater does not stop the service, and tries again at the next run

#### Scenario: Old claim without a result
- **WHEN** a UniFi grant ended without a result
- **THEN** it does not delay the update

### Requirement: New version is accepted only after a closed trial
The updater MUST close and stop the service before it makes a complete backup. It MUST start the new version closed, and open it only after it was ready without a break for the time of the trial. If the trial fails, it MUST restore the database and the earlier image before it opens the service. It MUST NOT try the same digest again without a person.

#### Scenario: Backup fails
- **WHEN** the backup is not complete
- **THEN** the updater starts the earlier version again and reports a failure

#### Scenario: Too little space for the backup
- **WHEN** the free space is less than the backup needs
- **THEN** the updater does not stop the service and reports a failure

#### Scenario: Disk is full during a return
- **WHEN** the state of a return cannot be written
- **THEN** the service stays closed, no data is lost, and the next run does the return again

#### Scenario: New version is not ready
- **WHEN** the new version does not become ready in time
- **THEN** the updater restores the backup and the earlier image, opens the service and reports a failure

#### Scenario: Failed digest is still approved
- **WHEN** the timer starts the updater again with the digest that failed
- **THEN** the updater does not stop the service

### Requirement: Interrupted update ends safely
After a stop of the updater or the host at any point, the next run MUST complete or reverse the update. The updater MUST NOT restore a backup after it opened the service, or when its closed file does not exist at the time of the return. It cannot detect that the service account or root removed this file and created it again. Until that run, a version on trial MUST stay closed. Each command that the updater starts MUST have a time limit.

#### Scenario: Host restarts during the trial
- **WHEN** the host restarts while the new version is on trial
- **THEN** the service stays closed, and the next run returns to the earlier version

#### Scenario: Updater stops after the acceptance
- **WHEN** the updater stops after it accepted the new version
- **THEN** the next run opens the service and does not restore the backup

#### Scenario: Somebody opened the service during the trial
- **WHEN** a trial ends or was interrupted, and the closed file of the updater does not exist
- **THEN** the updater does not restore the backup, keeps the version that ran and reports a failure

#### Scenario: Backup is lost
- **WHEN** a return finds no backup, and the database is not the renamed backup
- **THEN** the service stays closed, and the updater reports a failure

#### Scenario: Image tag is lost
- **WHEN** the image tag does not name the image of the recorded state after a loss of power
- **THEN** the updater sets the tag again before it opens the service

#### Scenario: Return is interrupted
- **WHEN** the updater stops during a return
- **THEN** the next run does the return again, with the same result

### Requirement: Updater is separate from the service
The updater MUST NOT read or change the tables of the database itself, and MUST NOT open the database with the rights of root. The service MUST NOT be able to start an update, choose an image or change the updater. An update of the service MUST NOT change the updater. The updater MAY replace itself only in the separate command `self-upgrade`, which a person starts and confirms, and only with a version that the installed updater verified.

#### Scenario: Schema of a new release
- **WHEN** a new release changes the tables
- **THEN** the installed updater can still update to it

#### Scenario: Database file is replaced by a link
- **WHEN** the service account puts a link in the place of the database or the closed file
- **THEN** the updater does not write through the link

#### Scenario: Update of the service
- **WHEN** the timer or `approve` updates the service
- **THEN** the installed version of the updater does not change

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
