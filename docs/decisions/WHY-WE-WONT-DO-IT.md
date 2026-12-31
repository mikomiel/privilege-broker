# Why we will not do it

This file records things that this project does not do, on purpose. An agent
proposes an entry and the maintainer decides. An entry is never rewritten; a
new entry supersedes it.

## WONT-001: No arbitrary shell or general commands

- **Status:** active, 2026-11-13
- **Decision:** The broker authorizes only bounded, typed operations. It
  offers no arbitrary shell execution and no approval-only advice without
  enforcement.
- **Why:** The agent should receive an outcome, not an infrastructure-wide
  credential or a shell.
- **Rejected:** Arbitrary shell execution. Approval-only advice without
  enforcement.
- **Evidence:** [AGENTS.md](../../AGENTS.md),
  [SECURITY.md](../../SECURITY.md), "Required product boundaries".
- **Revisit when:** not recorded

## WONT-002: No automatic or standing approval

- **Status:** active, 2026-12-26
- **Decision:** No language model approves requests automatically. No standing
  permission works without a person.
- **Why:** A person should judge every change. A standing permission would be
  a privilege granted in advance.
- **Rejected:** Automatic approval by a language model. Standing permissions.
- **Evidence:** [docs/roadmap.md](../../docs/roadmap.md), "Not planned", and
  [README.md](../../README.md).
- **Revisit when:** not recorded

## WONT-003: No plugin loader or provider registry

- **Status:** active, 2026-12-23
- **Decision:** Providers call the shared core through normal function calls.
  There is no dynamic plugin loader, provider registry or speculative provider
  framework.
- **Why:** Two providers do not show what an interface must contain, and
  loaded code would run with signing authority.
- **Rejected:** A provider plugin interface.
- **Evidence:** [Service core
  design](../../openspec/changes/archive/2026-12-24-split-service-core/design.md),
  "Alternatives", and [docs/architecture.md](../../docs/architecture.md).
- **Revisit when:** not recorded
