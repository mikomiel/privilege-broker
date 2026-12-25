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
The updater MUST NOT read or change the tables of the database itself, and MUST NOT open the database with the rights of root. The service MUST NOT be able to start an update, choose an image or change the updater. The updater MUST NOT update itself.

#### Scenario: Schema of a new release
- **WHEN** a new release changes the tables
- **THEN** the installed updater can still update to it

#### Scenario: Database file is replaced by a link
- **WHEN** the service account puts a link in the place of the database or the closed file
- **THEN** the updater does not write through the link
