Each task is one pull request of at most about 400 net lines, with its tests and documentation. Each needs a public-content scan, exact-head CI, an independent review of the exact head and a human merge. The author checks each source reference of the design at the current `main` first. A task with a schema step gets its number from the maintainer of the core modules. All tasks refer to [issue #155](https://github.com/mikomiel/privilege-broker/issues/155).

## 1. Refusal codes

- [x] 1.1 Add the list of codes, the refusal class and one format for the body limit, validation, the request limiter, identity refusals, unknown paths and unknown methods. Document the list. Test each of these refusals, that the status and `detail` or `error` of today stay, and that the document equals the source. [Issue #155](https://github.com/mikomiel/privilege-broker/issues/155)
- [x] 1.2 Add the codes to the PVE and enrollment routes. Test each refusal of each route, the unchanged status, and one code for each passkey failure. [Issue #155](https://github.com/mikomiel/privilege-broker/issues/155)
- [x] 1.3 Add the codes to the UniFi and operator routes. Test each refusal, and add a test that fails when a refusal in the source has no code. [Issue #155](https://github.com/mikomiel/privilege-broker/issues/155)
- [x] 1.4 Give the broker client the code of a refusal. Test a known, an unknown, a missing and a damaged code, and a body that is not JSON. [Issue #155](https://github.com/mikomiel/privilege-broker/issues/155)

## 2. Link, interval and key check

- [x] 2.1 Add `approval_url` to the PVE create reply, `expires_at` to the UniFi replies and `poll_after_seconds` to both providers. Test each state that exists before the result route, and that the link equals the link in the notification. The two `awaiting_report` values come with 4.1. [Issue #155](https://github.com/mikomiel/privilege-broker/issues/155)
- [x] 2.2 Compare the fingerprint in the bridge. Test a different and a missing fingerprint, a failed cancellation, and that no link, input or key stays. [Issue #155](https://github.com/mikomiel/privilege-broker/issues/155)

## 3. Idempotent creation

- [x] 3.1 Add the key to the PVE create route with its schema step. Test a lost reply, each different input value, another identity, two stores with the same key, a final first request, a full pending limit, a changed policy, one notification, an unchanged deadline and an old client. Needs 1.2. [Issue #155](https://github.com/mikomiel/privilege-broker/issues/155)
- [x] 3.2 Do the same for UniFi, and test a key whose request was deleted by the retention. Needs 1.3 and 3.1. [Issue #155](https://github.com/mikomiel/privilege-broker/issues/155)
- [x] 3.3 Let the client send the header and the bridge repeat a lost create call once. Test a lost first reply, two lost replies, a refusal of the second call, a request that was approved between the calls, the total time and an old broker. Needs 1.4, 2.2 and 3.1. [Issue #155](https://github.com/mikomiel/privilege-broker/issues/155)

## 4. PVE result

- [x] 4.1 Add the result route, the statement of the worker, the schema step, the two audit events, the new status members and the two `awaiting_report` values of `poll_after_seconds`. Replace the statement in `docs/architecture.md` that the broker accepts no execution evidence. Test each refusal, `poll_after_seconds` with and without an expected report, a repeated and a different report, two stores, a late report, a conflict that stays after a restart, and that no result permits a second certificate. Needs 1.2. [Issue #155](https://github.com/mikomiel/privilege-broker/issues/155)
- [x] 4.2 Show the state, the code and `reported by the worker, not verified` on the approval page and in the history. Test each state, an old request, a worker that does not report, and that a claim does not have the colour of success. Needs 4.1. [Issue #155](https://github.com/mikomiel/privilege-broker/issues/155)
- [x] 4.3 Make the report from the local result in the worker and store it in `reports/`. Write the local status `unknown` when the report of a dispatch is `uncertain`, for each exit status, as [issue #181](https://github.com/mikomiel/privilege-broker/issues/181) describes. Test each row of the table in the design, a stop after each write, and an older worker with the same directory. [Issue #155](https://github.com/mikomiel/privilege-broker/issues/155)
- [x] 4.4 Send the reports and the statement with the certificate request. Test each reply class, the growing wait, the limit for each poll, the time limit, an old broker and pending requests during an outage. Update the worker guide with the upgrade order. Needs 1.4, 4.1 and 4.3. [Issue #155](https://github.com/mikomiel/privilege-broker/issues/155)

## 5. Acceptance

- [ ] 5.1 Run one synthetic lifecycle with a new broker, bridge and worker, and one for each mixed pair in the design. Check that the release notes name the new `execution_state` values and the upgrade order. [Issue #155](https://github.com/mikomiel/privilege-broker/issues/155)

A release, the upgrade of the broker, bridge and worker, and runtime acceptance are separate work that the operator authorizes.
