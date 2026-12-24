## Why

`pve/service.py` owns parts that every provider uses: the database, the audit log, passkeys and signing keys. `unifi.py` and `ui/operator.py` import from the PVE package and use private members of its store. Sign-in, PVE approval and UniFi approval each have their own challenge code, with different rules for one-time use. The management of admins and passkeys needs one shared base for this.

## What Changes

- Move agent identity, canonical encoding, signing, the store, the audit log and the passkey checks into `privilege_broker/core/`, in small pull requests that change no behaviour.
- Number the schema changes. A step and its number commit together, and a release refuses a database with a newer number.
- Use one passkey ceremony for sign-in, PVE approval and UniFi approval. Its challenge is bound to a purpose, a subject and a document digest, and is used once.
- Keep the existing import paths as re-exports.

## Capabilities

### Modified Capabilities

- `operation-authorization`: one ceremony for every passkey decision, and numbered schema changes.

## Non-goals

- A plugin loader, a provider registry or a new provider.
- A change to the format or algorithm of requests, leases, grants or certificates. Ed25519 stays, but the core does not assume it.
- New admin features, audit export, metrics or outcome reporting.
- A change to the worker, dispatcher, bridge or command-line programs.

## Impact

Python imports, the database schema and the challenge storage change. Routes, response formats and configuration do not. A deployer takes a database backup before the upgrade that adds schema numbers. Tracked in [issue #119](https://github.com/mikomiel/privilege-broker/issues/119).
