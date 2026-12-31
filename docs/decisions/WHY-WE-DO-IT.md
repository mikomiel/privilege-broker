# Why we do it

This file records choices that this project keeps. An agent proposes an entry
and the maintainer decides. An entry is never rewritten; a new entry
supersedes it.

## WHY-001: Thin Go MCP server over one Python bridge

- **Status:** active, 2026-12-24
- **Decision:** The MCP server is a thin Go stdio process without broker
  credentials. It calls one Python bridge command that keeps all credential
  handling.
- **Why:** A Go server uses about 3 MiB per idle session, against about 60 MiB
  for Python. One implementation of the trust boundary avoids fixing each
  security defect twice.
- **Rejected:** The complete bridge in Go: two implementations of one trust
  boundary can differ. One shared HTTP instance: it needs a port, a token in
  each client and a service. A Python stdio server: memory grows with each
  session.
- **Evidence:** [MCP server
  design](../../openspec/changes/package-agent-and-node-interfaces/design.md),
  decision 5.
- **Revisit when:** not recorded

## WHY-002: The updater attestation check cannot be turned off

- **Status:** active, 2026-12-24
- **Decision:** The updater keeps the image name, signing workflow, token
  issuer and verifier path as constants. No option skips the attestation
  check.
- **Why:** An option for these values would be a way to turn the check off.
- **Rejected:** A configuration file or options for these values. An option
  that skips the check.
- **Evidence:** [Updater
  design](../../openspec/changes/archive/2026-12-25-add-broker-updater/design.md),
  [privilege_broker/updater.py](../../privilege_broker/updater.py).
- **Revisit when:** not recorded

## WHY-003: The public source started from a snapshot

- **Status:** active, 2026-11-12
- **Decision:** The product was extracted as a bounded source snapshot with
  recorded provenance, not by splitting the history of a private repository.
- **Why:** A full history split could disclose old private values. It would
  also couple the public history to unrelated deployment changes.
- **Rejected:** A full history split.
- **Evidence:** [Extraction
  design](../../openspec/changes/archive/2026-11-15-extract-pve-foundation/design.md).
- **Revisit when:** not recorded
