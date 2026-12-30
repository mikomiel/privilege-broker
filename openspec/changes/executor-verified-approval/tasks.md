## Design

- [x] 0.1 Write `.openspec.yaml`, `proposal.md`, `design.md`, `tasks.md` and the `executor-approval` spec delta.
- [ ] 0.2 Pass the public-content scan, exact-head CI and independent review, and get the maintainer decisions M1 to M8. ([Issue #141](https://github.com/mikomiel/privilege-broker/issues/141))

> A ticked task states only the stage of its section. Source tests do not prove a deployment or runtime acceptance.

## Prototype (before any product code)

- [ ] 1.1 Write an offline prototype in `tests/` with synthetic keys: document, challenge, verifier, file ledger and lock. No file under `privilege_broker/`, no network and no new dependency. One valid control case runs its operation once. ([Issue #141](https://github.com/mikomiel/privilege-broker/issues/141))
- [ ] 1.2 Test each refusal of the assertion: real broker signature without an assertion, changed document, other purpose, other executor, wrong origin, wrong RP ID, `crossOrigin` true, `topOrigin` present, extensions or attested data, missing UP, missing UV, a key that is not pinned, another key for a pinned ID, a revoked key, an algorithm that is not `ES256`, a PEM key that is not P-256. ([Issue #141](https://github.com/mikomiel/privilege-broker/issues/141))
- [ ] 1.3 Test each refusal of the local rules: expired document with the boundary values, clock before the issue time, action or target outside the limit, purpose that is not in the closed list, changed input. For the pin file: group or other write access, wrong owner, a directory that another account can change, a symbolic link, a second hard link. ([Issue #141](https://github.com/mikomiel/privilege-broker/issues/141))
- [ ] 1.4 Compare the verifier with `webauthn` 3.1.0 on the same assertions, and test that the present challenges and the new one never match. ([Issue #141](https://github.com/mikomiel/privilege-broker/issues/141))
- [ ] 1.5 Test recovery: a replay after the expiry, after a key removal and after a limit change returns the stored state; a process end before and after each ledger step; a claim or a result that cannot be written; an envelope with a wrong form gets no statement about a row; a document that expires, a pin that is removed and a limit that changes between the first check and the claim give no claim. No path runs the operation twice. ([Issue #141](https://github.com/mikomiel/privilege-broker/issues/141))
- [ ] 1.6 Test with two processes: a replay during a live operation gives `in_progress` and the result is still stored; after a killed process the row is `UNKNOWN`; a new document for that target is refused until `resolve`, also for another action; `resolve` refuses a live row and never makes the old nonce usable; the same envelope before the claim gives `busy` without a statement that the document did not run, and the first process still runs it once; no new document is made and no row is deleted while another process holds the lock. ([Issue #141](https://github.com/mikomiel/privilege-broker/issues/141))
- [ ] 1.7 Test a missing, a damaged, an unreadable and a new ledger. The first three give `unavailable`, also for the envelope of an operation that ran. An unexpired envelope from before the new ledger is refused, also in the same second. ([Issue #141](https://github.com/mikomiel/privilege-broker/issues/141))

## Hardware check

- [ ] 2.1 With a test security key and a test RP ID, check the output of `fido2-cred`, a browser assertion for that credential and the flags and length of authenticator data. Record the result. Change the design if it does not hold. ([Issue #141](https://github.com/mikomiel/privilege-broker/issues/141))

## Source (one pull request each, after tasks 1 and 2)

- [ ] 3.1 Add the verifier and the pin file rules to the base package, with a base-wheel import test without the `server` extra. ([Issue #141](https://github.com/mikomiel/privilege-broker/issues/141))
- [ ] 3.2 Add the document, the ledger, the lock and the recovery behaviour with the standard library only. ([Issue #141](https://github.com/mikomiel/privilege-broker/issues/141))
- [ ] 3.3 Add `privilege-broker-approval` with `pins`, `init-ledger`, `resolve` and the verifier call, and the guide for the first key, the separate security key, a revocation and a restore. ([Issue #141](https://github.com/mikomiel/privilege-broker/issues/141))
- [ ] 3.4 Add the broker side: show the document and carry the assertion. Test that the assertion gives no sign-in, approval or identity change, and that the PVE lease and certificate bytes do not change. ([Issue #141](https://github.com/mikomiel/privilege-broker/issues/141))
- [ ] 3.5 For each source pull request: public-content scan, exact-head CI and independent review of the exact head. ([Issue #141](https://github.com/mikomiel/privilege-broker/issues/141))

## Consumers (each with its own design)

- [ ] 4.1 Broker update: follow section 8 of the design for the place of the claim, the document lifetime, the verifier environment and an interrupted update. ([Issue #142](https://github.com/mikomiel/privilege-broker/issues/142))
- [ ] 4.2 Policy change: blocked until a change adds an independent preview. ([Issue #143](https://github.com/mikomiel/privilege-broker/issues/143))
- [ ] 4.3 Ansible operation: registered operations without free input. Free input needs an independent preview first. ([Issue #144](https://github.com/mikomiel/privilege-broker/issues/144))
- [ ] 4.4 Node operations: blocked until a change adds an independent preview. ([Issue #404](https://github.com/mikomiel/privilege-broker/issues/404))

## Consumer cutover and runtime acceptance (separate authorization)

- [ ] 5.1 Create and pin two keys, make the ledger and turn the check on for the broker update on a test host. ([Issue #142](https://github.com/mikomiel/privilege-broker/issues/142))
- [ ] 5.2 On that host, see one approved run and live refusals of a replay and of an envelope without a valid assertion, and remove one key. ([Issue #142](https://github.com/mikomiel/privilege-broker/issues/142))
