Each task is one pull request of at most about 400 net lines, not counting moved lines, with its tests and documentation. Each needs exact-head CI, an independent review, a public-content scan and a human merge. All tasks refer to [issue #119](https://github.com/mikomiel/privilege-broker/issues/119).

## 1. Fix before the moves

- [ ] 1.1 Decide every PVE transition in its write transaction and store an observed expiry on its own. Test two stores on one database. [Issue #118](https://github.com/mikomiel/privilege-broker/issues/118)

## 2. Moves without a behaviour change

- [ ] 2.1 Move identity, canonical encoding and signing. Test that the old names are the same objects and that `core/` imports no provider and no `ui` module.
- [ ] 2.2 Move the store, the audit log and the passkey table access. Give the transaction and the audit append public names, and use them in `unifi.py` and `ui/operator.py`.

## 3. Schema

- [ ] 3.1 Add the numbered migrations. Test an empty database, a database of each released schema, a failed step, two processes, a second start, a newer number and an open without a migration. Document the backup before the upgrade.

## 4. Ceremony

- [ ] 4.1 Add the ceremony and use it for PVE approval. Test every refusal and its audit event, a second use after a failure, the limit of open challenges, two operators and a passkey that is removed meanwhile.
- [ ] 4.2 Use it for UniFi approval and sign-in. Test each purpose against the others. Remove the old challenge code and the private names.

## 5. Close

- [ ] 5.1 Update the module description in the architecture guide and archive this change.
