Each task is one pull request of at most about 400 net lines, with its tests and documentation. Each needs a public-content scan, exact-head CI, an independent review of the exact head and a human merge. The author checks each source reference of the design at the current `main` first. All tasks refer to [issue #156](https://github.com/mikomiel/privilege-broker/issues/156).

## 1. Readiness

- [x] 1.1 Add the token file, the access layer and `GET /ready` with its four checks, and the schema step for its one-row table. Test each code: a read-only database, a full database, low storage, a busy lock, a second SQLite writer, a missing and an unusable key, and an unusable temporary directory. Test that a wrong token, another method and a path with a final slash get exactly the reply of an unknown path, that `/openapi.json` does not list the paths, that the check issues no certificate, and that a wrong token file stops the start. [Issue #156](https://github.com/mikomiel/privilege-broker/issues/156)

## 2. Metrics and alerts

- [x] 2.1 Add the list of event names, the event totals with their schema step, and `GET /metrics` with the readiness and event values. Test that the list equals the names in the source, that a total commits and rolls back with its row, that the step counts the present rows, and that a database that does not answer still gives a reply. [Issue #156](https://github.com/mikomiel/privilege-broker/issues/156)
- [x] 2.2 Add the counter of HTTP replies. Test a refusal by the limiter, a body that is too large, an unhandled error, an unknown path and an unknown method. Test that marker text in a reason, identity, target and address does not appear in the metrics. [Issue #156](https://github.com/mikomiel/privilege-broker/issues/156)
- [x] 2.3 Add the sample alert rules and the first response for each one. Test that each metric and label value in the rules exists. [Issue #156](https://github.com/mikomiel/privilege-broker/issues/156)

## 3. Maintenance

- [x] 3.1 Add the maintenance task and move the UniFi retention into it, without a change of its rules. Test the batch size, a failed run, the shutdown during a run and the longest wait for the lock. [Issue #156](https://github.com/mikomiel/privilege-broker/issues/156)
- [ ] 3.2 Store the expiry of both providers with the new event names and the schema step for old requests, and add the alerts for this task and for an approval that was not picked up. Test the deadline of each provider, a read at the same time, two processes, and an upgrade with old requests in each state. [Issue #156](https://github.com/mikomiel/privilege-broker/issues/156)

## 4. Audit copy and retention

- [x] 4.1 Add `privilege-broker-audit export`. Test the first run, a run without new rows, an early stop, two runs at the same time, a gap that is reported once, the newest rows deleted, a replaced database, and a run while the service writes. [Issue #156](https://github.com/mikomiel/privilege-broker/issues/156)
- [ ] 4.2 Add `privilege-broker-audit verify`, and add the export directory to the restore guide. Test a changed row, a missing identity event, a missing young and old row, a damaged and a missing file, and a gap that a header records. [Issue #156](https://github.com/mikomiel/privilege-broker/issues/156)
- [ ] 4.3 Add the audit retention. Test that nothing is deleted without the setting, a value below the minimum, a row whose request exists, an identity event, the newest audit row, a refused sign-in, and `verify` after a deletion. Needs 3.1 and 4.2. [Issue #156](https://github.com/mikomiel/privilege-broker/issues/156)

## 5. Unknown outcomes and PVE retention

- [ ] 5.1 Store unknown UniFi outcomes once, show open cases in the console, add "checked" and the alert. Test a late result, a repeated run, a missing session, a wrong `Origin` and the cases that exist at the upgrade. Needs 3.1. [Issue #156](https://github.com/mikomiel/privilege-broker/issues/156)
- [ ] 5.2 Do the same for PVE. Test a missing report with and without the announcement, two different reports and a late result. Needs 5.1 and the PVE result of [issue #155](https://github.com/mikomiel/privilege-broker/issues/155). [Issue #156](https://github.com/mikomiel/privilege-broker/issues/156)
- [ ] 5.3 Add the retention of PVE requests. Test each state, an open unknown outcome, the minimum value and an upgrade without the setting. Needs 5.2. [Issue #156](https://github.com/mikomiel/privilege-broker/issues/156)

A release, a deployment, the monitoring system and the copy on another host are separate work that the deployer does. Source tests do not prove that an alert reaches a person.
