## Design

- [x] 0.1 Write `.openspec.yaml`, `proposal.md`, `design.md`, `tasks.md` and the `executor-approval` spec delta. ([Issue #141](https://github.com/mikomiel/privilege-broker/issues/141))
- [ ] 0.2 Pass the public-content scan, exact-head CI and independent review, and get the maintainer decisions M1 to M8. ([Issue #141](https://github.com/mikomiel/privilege-broker/issues/141))

> A ticked task states only the stage of its section. Source tests do not prove a deployment or runtime acceptance.

## Offline prototype (before any product code)

- [ ] 1.1 Write a prototype in `tests/` with synthetic keys: proof, verifier, key file and claim store. No file under `privilege_broker/`, no network and no new dependency. One valid case for each algorithm runs its operation once. ([Issue #141](https://github.com/mikomiel/privilege-broker/issues/141))
- [ ] 1.2 Test each refusal of the assertion: wrong client data type, challenge, origin or RP ID hash; `crossOrigin` true; `topOrigin` present; authenticator data of 36 and 38 bytes; UP or UV clear; BE, BS, AT or ED set; bad signature; unknown credential ID; other key for a pinned ID; wrong key type or curve. ([Issue #141](https://github.com/mikomiel/privilege-broker/issues/141))
- [ ] 1.3 Test each refusal of the proof: missing proof with a valid lease; unknown, missing or duplicate JSON names in the input, the proof and the client data; `true` as a number; base64url that is not canonical; each size limit; changed request field; other action or container; other request digest or approval ID; assertion for each other purpose. ([Issue #141](https://github.com/mikomiel/privilege-broker/issues/141))
- [ ] 1.4 Test the exact limits `deadline - 300` and `deadline + 180` and one second outside each. Test an honest approval in the last second with the maximum hold, the last pickup and the last login. ([Issue #141](https://github.com/mikomiel/privilege-broker/issues/141))
- [ ] 1.5 Test the key file: missing, empty and damaged. Test the key file and the claim database: wrong owner, group or other write access, second hard link, symbolic link in each part of the path, and an unsafe directory at each level. Test that a removed key is refused at the next request. ([Issue #141](https://github.com/mikomiel/privilege-broker/issues/141))
- [ ] 1.6 Test single use: two leases with one digest, also in two processes at the same time, run once, and the second answer is unknown and not a refusal; the same lease returns the stored result; a process end before and after the claim and before the result; a claim that cannot be written; a row without a digest from an older dispatcher, whose lease still returns its stored result. ([Issue #141](https://github.com/mikomiel/privilege-broker/issues/141))
- [ ] 1.7 Test that a container on another node gives `not_on_this_node` without a claim, also with an invalid proof. ([Issue #141](https://github.com/mikomiel/privilege-broker/issues/141))
- [ ] 1.8 Compare the verifier with `webauthn` on the same valid and invalid assertions. ([Issue #141](https://github.com/mikomiel/privilege-broker/issues/141))

## Hardware and browser check (before any product code)

- [ ] 2.1 With a test broker and each type of security key: register in the browser, run both first-key procedures and record the algorithm and the results. A key that is not in the hand must fail the second procedure. ([Issue #141](https://github.com/mikomiel/privilege-broker/issues/141))
- [ ] 2.2 On each type of computer, phone and browser that a person uses for approvals: capture one test approval. Record UP, UV, BE, BS, AT, ED, the length, the client data names and what the prompt shows. Verify the capture with the prototype. Change the design if a rule does not hold. ([Issue #141](https://github.com/mikomiel/privilege-broker/issues/141))

## Source (one small pull request each, after tasks 1 and 2)

- [ ] 3.1 Move the challenge calculation to the base package, without a change of its bytes. ([Issue #141](https://github.com/mikomiel/privilege-broker/issues/141))
- [ ] 3.2 Add the verifier and the key file rules, with an import test of the base wheel without the `server` extra. The tests of tasks 1.1 to 1.5, 1.7 and 1.8 run against this code. ([Issue #141](https://github.com/mikomiel/privilege-broker/issues/141))
- [ ] 3.3 Add the request digest to the claim store. Test the upgrade of a present database, its use by the previous dispatcher and the cases of task 1.6. ([Issue #141](https://github.com/mikomiel/privilege-broker/issues/141))
- [ ] 3.4 Store and send the proof in the broker, with the size limits. Test that the signed lease bytes do not change, that no proof is given during the hold or after a withdrawal, that no log has a proof, that the largest proof fits the dispatcher input, and that the previous worker and dispatcher work. ([Issue #141](https://github.com/mikomiel/privilege-broker/issues/141))
- [ ] 3.5 Add `--approver-keys`, its `--check` output and the local log to the dispatcher. Test that no input, lease member or environment value turns the check off, that the previous dispatcher refuses the option, that the line `check passed` stays, that the system log gets each claimed operation, and that without the option only the claim of the request digest is new. ([Issue #141](https://github.com/mikomiel/privilege-broker/issues/141))
- [ ] 3.6 Update the sample wrapper and the node guide: first key, separate key, revocation, conditions on the node with an `sshd -T` check, wait of 10 minutes, rollback, a new installation of the node files and the threats that stay. Add the export command only if task 2.1 shows the need. ([Issue #141](https://github.com/mikomiel/privilege-broker/issues/141))
- [ ] 3.7 For each source pull request: public-content scan, exact-head CI and independent review of the exact head. ([Issue #141](https://github.com/mikomiel/privilege-broker/issues/141))

## Consumer cutover and runtime acceptance (separate authorization)

- [ ] 4.1 On one node: check the conditions of section 8, update the broker and then the dispatcher, pin the key, stop all access for 10 minutes and turn the option on. ([Issue #141](https://github.com/mikomiel/privilege-broker/issues/141))
- [ ] 4.2 On that node with a test container: see one approved run, a refusal of a passkey that is not pinned, a refusal without a proof and a refusal after the key is removed. Then do the rollback once. ([Issue #141](https://github.com/mikomiel/privilege-broker/issues/141))
- [ ] 4.3 Turn the option on for each other node. ([Issue #141](https://github.com/mikomiel/privilege-broker/issues/141))

## Later consumers (each with its own design)

- [ ] 5.1 Pull executor: define the new signed request before a route creates a pull request, and test that an executor with the check on refuses a proposal that the signed digest does not cover. ([Issue #141](https://github.com/mikomiel/privilege-broker/issues/141))
- [ ] 5.2 Ansible operation: define its own signed request. ([Issue #144](https://github.com/mikomiel/privilege-broker/issues/144))
- [ ] 5.3 Policy change: blocked until an independent preview exists. ([Issue #143](https://github.com/mikomiel/privilege-broker/issues/143))
- [ ] 5.4 Node operations: blocked until an independent preview exists. ([Issue #404](https://github.com/mikomiel/privilege-broker/issues/404))
