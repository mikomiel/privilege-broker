## ADDED Requirements

### Requirement: A configured destination is usable at start
When a notification destination file is configured, the broker MUST NOT start if the file is missing, unreadable or empty. The error MUST name the setting and the kind of problem, and MUST NOT contain the path or any part of the content.

#### Scenario: The file cannot be used
- **WHEN** the setting has a value and the file is missing, unreadable or empty
- **THEN** the broker does not start, opens no database and reports the setting and the kind of problem

#### Scenario: The operator repairs the file
- **WHEN** the operator repairs the file or removes the setting and starts the broker again
- **THEN** the broker starts

### Requirement: Disabled notifications are visible
Notifications are optional. When no destination file is configured, the broker MUST start and MUST write one visible log line that notifications are off.

#### Scenario: No destination is configured
- **WHEN** the broker starts without the setting or with an empty value
- **THEN** it serves requests, and its log has one line that notifications are off
