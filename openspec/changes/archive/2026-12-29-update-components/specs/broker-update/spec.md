## MODIFIED Requirements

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
