# unifi-firewall-approvals Specification

## Purpose

Bind a verified operator approval to one typed UniFi Network firewall operation and report its execution result through the broker.

## Requirements

### Requirement: A UniFi approval is bound to an immutable proposal

The broker MUST admit only configured identities and typed requests from a closed set: firewall policy create, update and delete, zone-pair policy reorder, single-zone-pair policy batch (`policy_batch`), and traffic-matching-list create, update and delete. The browser proposal and signing input MUST bind the same request and digest.

#### Scenario: A proposal changes after approval

- **WHEN** the presented payload or request identity differs from the approved digest
- **THEN** execution authorization SHALL be refused

### Requirement: A trusted executor can claim once

The broker MUST reserve the approved request durably for its configured executor before issuing the signed grant. It MUST accept a result only from that executor.

#### Scenario: A claim is repeated after a transport loss

- **WHEN** a second claim arrives for a consumed approval
- **THEN** the broker SHALL refuse the claim and preserve the recorded outcome or uncertainty

### Requirement: Reorder and traffic-list operations are opt-in
Policy MUST refuse a reorder proposal or a `policy_batch` proposal with non-null `after_order` unless it enables reordering for a listed zone pair, and a traffic-matching-list proposal unless it lists the site. An executor MUST receive only the operation classes that it declares, and an executor that declares none MUST receive only firewall policy create, update and delete.

#### Scenario: An executor does not declare a new operation class
- **WHEN** an executor that declares no capabilities asks for work
- **THEN** approved reorder, `policy_batch`, and traffic-list requests are not listed or claimable for it
