Each task is one pull request of at most about 400 net lines, not counting moved lines, with its tests and documentation. Each needs exact-head CI, an independent review, a public-content scan and a human merge.

## 1. Fix before the moves

- [x] 1.1 Decide every PVE transition in its write transaction and store an observed expiry on its own. Test two stores on one database. [Issue #118](https://github.com/mikomiel/privilege-broker/issues/118)
- [x] 1.2 Add the browser hardening of design decision 9 in `admin-passkey-management`: response headers with a nonce on every HTML page, and the `Origin` check on denial. [Issue #117](https://github.com/mikomiel/privilege-broker/issues/117)

## 2. Moves without a behaviour change

- [x] 2.1 Move identity, canonical encoding and signing. Test that the old names are the same objects and that `core/` imports no provider and no `ui` module. [Issue #119](https://github.com/mikomiel/privilege-broker/issues/119)
- [x] 2.2 Move the store, the audit log and the passkey table access. Give the transaction and the audit append public names, and use them in `unifi.py` and `ui/operator.py`. [Issue #119](https://github.com/mikomiel/privilege-broker/issues/119)

## 3. Schema

- [ ] 3.1 Add the numbered migrations. Test an empty database, a database of each released schema, a failed step, two processes that start together on an empty and on an older database, a lock that is held too long, a second start, a newer number and an open without a migration. Document the backup before the upgrade and the steps for a restore. [Issue #119](https://github.com/mikomiel/privilege-broker/issues/119)

## 4. Ceremony

- [ ] 4.1 Add the ceremony and use it for PVE approval. Require the configured `Origin` header on PVE approval and on the completion of a passkey enrollment, before the broker consumes a challenge. Store the start of an approval and the start of an enrollment in one transaction with its audit event. Test both routes with a missing, a `null` and a foreign origin. Test every refusal and its audit event, an expired challenge, a challenge of another request with the same digest, a second use after a failure, an attempt with another challenge that leaves the challenge of the operator usable, the text that tells the operator to click again, the limit of open challenges, two operators and a passkey that is removed meanwhile. [Issue #119](https://github.com/mikomiel/privilege-broker/issues/119)
- [ ] 4.2 Use it for UniFi approval and sign-in. Test each purpose against the others, and an expired challenge for each. Remove the old challenge code and the private name `_transaction`. [Issue #119](https://github.com/mikomiel/privilege-broker/issues/119)

## 5. Close

- [ ] 5.1 Update the module description in the architecture guide and archive this change. [Issue #119](https://github.com/mikomiel/privilege-broker/issues/119)
