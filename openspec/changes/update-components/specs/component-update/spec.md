## ADDED Requirements

### Requirement: A person on the host confirms each component update
`upgrade`, `return` and `self-upgrade` MUST run only as root on a terminal and MUST ask for a confirmation that names the current and the new version. `upgrade` MUST refuse a version that is older than the current one. The documentation MUST NOT describe the terminal check as a protection against a root process.

#### Scenario: No terminal
- **WHEN** a timer or a script without a terminal runs one of these commands
- **THEN** the updater refuses it and changes nothing

#### Scenario: Decline
- **WHEN** the person does not confirm
- **THEN** the current version continues without a stop

#### Scenario: Older version
- **WHEN** `upgrade` gets a version older than the current one
- **THEN** the updater refuses it and names `return`

### Requirement: Release files are verified before use
The updater MUST verify each release file with the identity of the release workflow for exactly the requested version before it opens the file or runs code from it. It MUST require a valid provenance statement and MUST NOT trust the reply that delivers it. This MUST also apply to files that a person copied to the host. No option may turn the check off.

#### Scenario: Attestation of another release
- **WHEN** a file has a valid attestation of a different version
- **THEN** the updater refuses it, and the current version continues

#### Scenario: Changed file
- **WHEN** the content of a file is not the content that the statement names
- **THEN** the updater refuses it and does not open it

#### Scenario: Host without internet access
- **WHEN** the files, their attestations and the trusted root are in the directory that `--from` names
- **THEN** the updater does the same checks without a network call

#### Scenario: Unexpected archive member
- **WHEN** a verified archive contains a path, a link or a name that is not expected
- **THEN** the updater refuses the archive and installs nothing

### Requirement: The switch between versions is atomic
Each version MUST have its own directory, and the path that the units and wrappers use MUST name exactly one complete version at any time. A program that started before the switch MUST NOT load files of the new version. The updater MUST keep the earlier version after a success.

#### Scenario: Interruption
- **WHEN** the host stops at any step of an update
- **THEN** the path names one complete version, and `upgrade` or `return` can run again

#### Scenario: Installation without version directories
- **WHEN** a real directory is at the path of the link
- **THEN** the updater refuses the update, prints the steps of the guide and changes nothing

### Requirement: A failed component update leaves the earlier version in use
The new version MUST check the settings and files of the host before the current version stops. If the new worker does not stay active, the updater MUST switch back and start the earlier version without a manual step. It MUST report which version is current.

#### Scenario: Invalid setting
- **WHEN** the new version refuses a setting of the host
- **THEN** the current version did not stop, and the message names the setting without its value

#### Scenario: Worker that does not stay active
- **WHEN** the new worker ends in the time of the trial
- **THEN** the earlier version runs again, and the command fails

#### Scenario: Check that cannot run
- **WHEN** the updater cannot find the settings of a component
- **THEN** it says that the check did not run, and does not report it as passed

### Requirement: An operation in progress ends before the worker changes
The updater MUST let a stopping worker finish its operation and store the result. It MUST NOT switch the version when the worker does not stop completely in the time that its unit permits.

#### Scenario: Operation during an update
- **WHEN** the worker executes an operation at the time of the stop
- **THEN** the operation ends, its result is stored, and only then the version changes

#### Scenario: Worker that does not stop
- **WHEN** the worker does not stop in the permitted time
- **THEN** the version does not change, and the updater starts the worker again

### Requirement: An update keeps the record of used leases
An update or a return MUST NOT copy, restore, move or remove the claim database of a dispatcher. The dispatcher of a release and that of the previous minor release MUST work with the same database, in both directions.

#### Scenario: Used lease after an update
- **WHEN** a lease that ran before the update is sent again after it
- **THEN** the dispatcher does not run the operation again

#### Scenario: Used lease after a return
- **WHEN** a lease that the new version used is sent again after a return
- **THEN** the earlier dispatcher does not run the operation again

### Requirement: The updater updates itself only in a separate run
`self-upgrade` MUST verify the new updater with the installed one. It MUST NOT run in the same call as an update of the service or of the components, and it MUST refuse while an update of the service is not complete.

#### Scenario: Update of the service that is not complete
- **WHEN** the service is in a trial of a new version
- **THEN** `self-upgrade` refuses and changes nothing

#### Scenario: New updater that does not start
- **WHEN** the new updater cannot print its version
- **THEN** the installed updater stays in use
