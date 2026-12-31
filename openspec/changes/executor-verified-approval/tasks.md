## Design

- [x] 0.1 Write the change documents and the spec deltas. ([Issue #141](https://github.com/mikomiel/privilege-broker/issues/141))
- [ ] 0.2 Pass the public-content scan, exact-head CI and independent review, and get the maintainer decisions M1 to M8. ([Issue #141](https://github.com/mikomiel/privilege-broker/issues/141))

> A ticked task states only the stage of its section. Source tests do not prove a deployment or runtime acceptance.

## Offline prototype (before any product code)

- [x] 1.1 Write a prototype in `tests/` with synthetic keys: proof, verifier, key file and claim store. No product file, network or new dependency. ([Issue #141](https://github.com/mikomiel/privilege-broker/issues/141))
- [x] 1.2 Test each refusal of step 5 in design section 6, also another retention for a prune, `true` as a number, 36 and 38 bytes of authenticator data, another curve and another purpose. ([Issue #141](https://github.com/mikomiel/privilege-broker/issues/141))
- [x] 1.3 Test each end of the time window and one second outside it, and an honest approval with the maximum hold, the last pickup and the last login. ([Issue #141](https://github.com/mikomiel/privilege-broker/issues/141))
- [x] 1.4 Test each unsafe state of section 4 for the key file and claim database, at each directory level, and a removed key. ([Issue #141](https://github.com/mikomiel/privilege-broker/issues/141))
- [x] 1.5 Test each row of design section 7, two leases with one digest at the same time, an older row without a digest and a container on another node. ([Issue #141](https://github.com/mikomiel/privilege-broker/issues/141))
- [x] 1.6 Compare the verifier with `webauthn` on the same assertions. ([Issue #141](https://github.com/mikomiel/privilege-broker/issues/141))
- [x] 1.7 Write the shared vectors of design section 2 and pass them in Python and JavaScript. ([Issue #141](https://github.com/mikomiel/privilege-broker/issues/141))

## Hardware and browser check (before any product code)

- [x] 2.1 With a prototype page on a test origin and each type of security key: make a key, prove it with `fido2-assert` and record the result. A key that is not in the hand must fail. ([Issue #141](https://github.com/mikomiel/privilege-broker/issues/141))

  Result: two USB security keys in Brave on Windows, with the page on `localhost`. Each signature was valid, with 37 bytes of authenticator data, UP and UV set, and BE, BS, AT and ED clear. The client data names were `type`, `challenge`, `origin` and `crossOrigin`. `fido2-assert` 1.16.0 proved each key with exit status 0, and refused the proof of one key with the public key of the other. Not tested: other browsers, Linux, macOS, phone and NFC.

- [ ] 2.2 On each computer, phone and browser that a person uses, with USB and NFC and a PIN: run one approval from a test broker behind the real kind of frontend, to the page and back, also through the optional sign-in in front of the page. Record the flags, length, client data names and prompt. Change the design if a rule does not hold. ([Issue #141](https://github.com/mikomiel/privilege-broker/issues/141))

## Source (one small pull request each, after tasks 1 and 2)

- [ ] 3.1 Move the challenge calculation to the base package without a change of its bytes. ([Issue #141](https://github.com/mikomiel/privilege-broker/issues/141))
- [ ] 3.2 Add the verifier and key file rules, with an import test of the base wheel without the `server` extra. Run tasks 1.1 to 1.6 against this code. ([Issue #141](https://github.com/mikomiel/privilege-broker/issues/141))
- [ ] 3.3 Add the request digest to the claim store. Test the upgrade of a present database, its use by the previous dispatcher and that no claim is deleted. ([Issue #141](https://github.com/mikomiel/privilege-broker/issues/141))
- [ ] 3.4 Add the page files. Run the JavaScript vector and refusal tests, also for BE and for a retention in the input, in CI, test that no network or storage function is used, and release the files with a digest. ([Issue #141](https://github.com/mikomiel/privilege-broker/issues/141))
- [ ] 3.5 Add the broker setting, the page round trip and the proof; `list` shows each admin ID. Test: without the setting nothing changes; with it, a sign-in passkey, a removed admin and a missing or invalid file cannot approve, an approver key cannot sign in, a prune with another retention in the broker policy is refused, a too large assertion is refused, and UniFi and sign-in work as before; signed lease bytes, hold and withdrawal stay; no log has a proof; the largest proof fits; the previous worker and dispatcher work. ([Issue #141](https://github.com/mikomiel/privilege-broker/issues/141))
- [ ] 3.6 Add `--approver-keys`, `--create-claims`, the `--check` output and the syslog line. Test that nothing else turns the check off, that the previous dispatcher refuses the option and that `check passed` stays. ([Issue #141](https://github.com/mikomiel/privilege-broker/issues/141))
- [ ] 3.7 Update the sample wrapper and guides from the design, with the common change of the retention, the key proof commands for Windows, macOS and Linux, with an `sshd -T` check. ([Issue #141](https://github.com/mikomiel/privilege-broker/issues/141))
- [ ] 3.8 For each source pull request: public-content scan, exact-head CI and independent review. ([Issue #141](https://github.com/mikomiel/privilege-broker/issues/141))

## Consumer cutover and runtime acceptance (separate authorization)

- [ ] 4.1 Select the final host name, publish the page by hand, check its bytes and headers and who can change it, make and prove two keys, compare the retention of the page, key files and policies, and set the broker file. ([Issue #141](https://github.com/mikomiel/privilege-broker/issues/141))
- [ ] 4.2 On one node: check the conditions of section 10, install the dispatcher and key file, stop all access for 10 minutes and turn the option on. ([Issue #141](https://github.com/mikomiel/privilege-broker/issues/141))
- [ ] 4.3 With a test container: see one approved run and a refusal without a proof, with a key that is not pinned and after the key is removed. Do the rollback once. ([Issue #141](https://github.com/mikomiel/privilege-broker/issues/141))
- [ ] 4.4 Turn the option on for each other node. ([Issue #141](https://github.com/mikomiel/privilege-broker/issues/141))

## Later consumers (each with its own design)

- [ ] 5.1 Pull executor: define the new signed request before a route creates a pull request. The present digest does not cover `proposal_json`, `arguments_digest`, `target_kind` or `target_id`. ([Issue #141](https://github.com/mikomiel/privilege-broker/issues/141))
- [ ] 5.2 Ansible operation: define its signed request with operation, source revision and inputs; free input needs an independent preview. ([Issue #144](https://github.com/mikomiel/privilege-broker/issues/144))
- [ ] 5.3 Policy change ([Issue #143](https://github.com/mikomiel/privilege-broker/issues/143)) and node operations ([Issue #404](https://github.com/mikomiel/privilege-broker/issues/404)): blocked until an independent preview exists.
