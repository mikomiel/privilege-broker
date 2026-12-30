## Context

Facts of the present code:

- `privilege_broker/core/ceremony.py`: each challenge is SHA-256 of the canonical JSON of `deadline`, `digest`, `nonce`, `purpose` and `subject`. `Ceremony.verify()` accepts only that value. The purposes are `sign-in`, `pve-approval`, `unifi-approval`, `identity-change` and `registration`.
- `privilege_broker/core/signing.py` signs leases and grants with Ed25519. `privilege_broker/pve/dispatcher.py` verifies the lease, checks its own policy copy and claims the lease once in `ClaimStore`.
- `ClaimStore.claim()` changes a `CLAIMED` row to `UNKNOWN` at the second presentation. It does not check if the first process still runs. The lease check comes before the ledger, so an expired lease gets a refusal and not the stored result. This design does not copy these two behaviours.
- `pyproject.toml`: the base package depends only on `cryptography`. `webauthn` is in the `server` extra.
- `docs/updater.md`: the updater is installed with `--no-deps` and imports only the standard library. Its environment has no `cryptography`.
- `privilege_broker/updater.py`, `approved_release()`: the consent file must be a regular file of root with one link, without group or other write access, in a directory that only root can change.

So the executor proves that the broker signed. It does not prove that a person approved.

## Goals

- A broker that an attacker controls, with all its keys, cannot make an executor run an operation without a passkey signature over that operation.
- The broker cannot add, replace or remove a passkey that an executor trusts.
- Each approval runs at most once. An uncertain operation is never repeated without a check by a person on the executor host.

## Recommendation

The executor makes the document and its nonce, as the issue proposes. It keeps both in its own ledger and accepts an approval only for a document that it made. It verifies the assertion with a pinned key and a small verifier. The broker only shows the document and carries bytes.

Version 1 has one consumer, the broker update of [#142](https://github.com/mikomiel/privilege-broker/issues/142). It has no part that this consumer does not need.

## Decisions

### 1. Trust root

Each executor reads one pin file at each check. No network code writes it.

```json
{
  "schema": "executor-pins-v1",
  "rp_id": "broker.example.test",
  "origin": "https://broker.example.test",
  "passkeys": [
    {"credential_id": "<base64url>", "algorithm": "ES256", "public_key": "<PEM>", "label": "key-a"}
  ]
}
```

The rules for the file are those of the consent file of the updater: root owns it, group and others cannot write it, it is a regular file with one link, a symbolic link is refused, and only root can change its directory. The directory rule also stops the return of an old pin file by a rename. The ledger directory has the same owner rule and mode `0700`.

First pin, with a FIDO2 security key and a workstation of the operator:

1. The operator makes a credential for the RP ID of the broker with `fido2-cred` of `libfido2`, with user verification. The tool gives the credential ID and the public key. No network is involved.
2. The operator puts the entry into the pin file of each executor, on a path that the broker cannot write.
3. `privilege-broker-approval pins` on the executor prints the fingerprint of each key. The operator compares it.

The executor cannot see where a public key came from. So "the key comes from the authenticator and not from the broker" is a duty of the operator. The guide must say this.

Revocation: a person removes the entry on each executor. The next check refuses the key. The broker cannot delay it. Pin two keys, so that the loss of one does not stop the work. The deployer must make sure that a configuration tool does not restore an old pin file, and that the broker has no authority over that tool.

That a browser accepts a credential that `fido2-cred` made is an assumption. Task 2 checks it with hardware.

Rejected:

- A key list from the broker, or a key that the operator copies from the broker page: the broker can put its own key there.
- A list that a pinned passkey signs and the broker delivers: the broker can hold back a revocation.

### 2. The document and the challenge

The executor makes the document after it checked its local limit. The document is canonical JSON (`canonical_json` of `core/canonical.py`).

```json
{"action":"broker.update","executor":"updater.example.test","expires_at":1798625400,
"inputs":{"release":"registry.example.test/broker:1.2.3@sha256:<64 hex>"},
"issued_at":1798625100,"nonce":"<43 base64url characters>","purpose":"broker-update",
"request_id":"00000000-0000-4000-8000-000000000001","rp_id":"broker.example.test",
"schema":"executor-approval-v1","target":{"id":"privilege-broker","kind":"service"}}
```

The example has line breaks for the page. The real bytes have none.

```text
challenge = SHA-256("privilege-broker.executor-approval.v1" || 0x00 || document_bytes)
```

- `nonce` is 32 random bytes from the executor. `executor`, `rp_id` and `target` come from its local configuration.
- `purpose` is from a closed list in the product. Version 1 has only `broker-update`. Each later consumer adds its purpose with its own change.
- `inputs` has the names that the action defines. A value is a short text or the SHA-256 of a longer byte string. The executor reads such a byte string once, checks it and uses those same bytes.
- Validity is `[issued_at, expires_at)` on the clock of the executor. The lifetime is a local setting for each action, with a default of 300 seconds.
- Domain separation: each present challenge hashes a text that starts with `{`. This one starts with a fixed label and a zero byte. So an assertion from an honest ceremony never matches the other format.

The executor stores the document bytes in its ledger and sends them to the broker with the credential IDs of its pins. The answer is an envelope:

```json
{"nonce": "...", "document_sha256": "...", "assertion":
 {"credential_id": "...", "authenticator_data": "...", "client_data_json": "...", "signature": "..."}}
```

The envelope does not have the document. The executor uses only its own stored bytes. So it does not parse a document from the network, and the broker selects no time, nonce or target name. The envelope adds no field to a lease, a certificate or a grant.

Cost: the executor and the broker need one more exchange before the approval. Each consumer design defines it.

### 3. Checks of the executor

In this order:

1. The envelope has at most 16 KiB and the correct form.
2. **The ledger, by nonce and document digest.** The ledger is missing, damaged or unreadable: answer `unavailable`. No such row: answer `not_known`. A row with a result or `UNKNOWN`: return it. This comes before each check of time, pins and limit. So a lost reply is recoverable after the expiry, after a revocation and after a change of the limit.
3. The lock (section 5). If another process holds it, answer `in_progress` for a claimed row and `busy` for an open one.
4. With the lock, read the row again. Continue only if it is `ISSUED`.
5. No row of the same target is `UNKNOWN` without a `resolve` (section 5).
6. The document is valid now. Its action, target and inputs are still inside the local limit, and its executor name, purpose and RP ID still agree with the local configuration.
7. The credential ID names one pinned entry. The algorithm is `ES256` and the PEM key is a P-256 key.
8. Client data: JSON without duplicate names; `type` is `webauthn.get`; `challenge` is the computed one; `origin` is the pinned one; `crossOrigin` is absent or `false`; `topOrigin` is absent. Other names are permitted, because browsers add them.
9. Authenticator data: exactly 37 bytes; the first 32 are SHA-256 of the pinned RP ID; user presence (UP) and user verification (UV) are set; the attested data and extension flags are clear.
10. The signature over `authenticator_data || SHA-256(client_data_json)` is valid.
11. Immediately before the claim, the executor checks the time, the pins and the limit again (steps 6 and 7, with the pin file read again). The pin file must still give the same RP ID, origin and key. Then it claims the nonce and starts the operation.

The answers are a closed list:

| Answer | Meaning |
| --- | --- |
| `refused` | For an envelope with a wrong form: no statement about a row. In all other cases the executor holds the lock and read the row as `ISSUED`: this document did not run |
| `busy` | Another process has the lock. This document can still run. Send the same envelope again |
| `unavailable` | The ledger is missing, damaged or unreadable. No statement about what ran |
| `not_known` | This ledger has no such document. This does not say that nothing ran |
| `in_progress` | The operation runs now |
| `succeeded`, `failed`, `unknown` | The stored state |

The signature counter is ignored. The nonce already stops a replay.

### 4. Preview

An assertion proves that a person used the key with verification. It does not prove what the person saw. A compromised broker can show one release and ask for a signature over another document.

- For the broker update, the local limit is sufficient. The updater accepts only a newer release of the configured repository with a valid attestation. The worst result is an update to another real, newer release.
- It is not sufficient where the worst operation inside the limit is not acceptable, or where the operation changes the limit. These operations need a preview that does not come from the broker.

| Consumer | Independent preview | Reason |
| --- | --- | --- |
| [#142](https://github.com/mikomiel/privilege-broker/issues/142) broker update | Not necessary | The updater bounds the release |
| [#143](https://github.com/mikomiel/privilege-broker/issues/143) policy change | Necessary | The change moves the limit itself |
| [#144](https://github.com/mikomiel/privilege-broker/issues/144) Ansible operation | Necessary, except for a registered operation without free input | A free input is not bounded |
| [#404](https://github.com/mikomiel/privilege-broker/issues/404) node operation | Necessary | A wrong operation affects all guests of the node |

Version 1 has no independent preview. So the operations that need one stay blocked. A later change can add a local command that shows the stored document and signs with its own origin. The closed list of purposes makes sure that no configuration turns such an operation on before that.

### 5. Single use and recovery

Each executor has one SQLite ledger with `synchronous=FULL` and mode `0600`. A row has the nonce (primary key), the document and its digest, the target, the state, times and the result.

```text
ISSUED -> CLAIMED -> SUCCEEDED | FAILED | UNKNOWN
```

**Live or dead.** An executor holds an exclusive `flock` on one lock file beside the ledger, from step 3 until it stored the result. It also holds this lock while it makes a new document. The kernel releases the lock when the process ends. So one operation runs at a time for each ledger. A process that gets the lock first changes each `CLAIMED` row to `UNKNOWN`, because no live executor can own it. Nothing else makes that change. A child process does not inherit the lock.

**States.** `FAILED` means that the executor knows that the operation ended. A timeout or an unclear end is `UNKNOWN`. An operation in the state `UNKNOWN` can still run outside the executor.

**Unknown blocks.** While a target has an `UNKNOWN` row, the executor makes no new document for that target and claims none, for any action. Otherwise a compromised broker could report a failed signature, and the person would repeat an uncertain operation without knowing it. A person checks the target on the executor host and runs `privilege-broker-approval resolve <nonce>`. The command shows the document, asks for a confirmation and records the time. It needs the lock and accepts only an `UNKNOWN` row. The row stays `UNKNOWN` and never runs. No broker is necessary, so the operator is not locked out.

**New document.** The executor makes a new document only while it holds the lock, because this deletes an `ISSUED` row. If another process holds the lock, it makes none. A new document for a target replaces a document of that target that is still `ISSUED`. The replaced row is deleted, and its nonce is then not known. Other rows stay.

| Event | Behaviour |
| --- | --- |
| Same envelope again, also after expiry, revocation or a limit change | Return the stored state. Run nothing |
| Same envelope while the operation runs | `in_progress`. The state does not change |
| Same nonce, other document digest | `not_known`. Run nothing |
| End of the process between claim and result | `UNKNOWN`. Never run it again, also if the operation may not have started |
| Claim cannot be written | `refused`. Run nothing |
| Result cannot be written | The row stays `CLAIMED` and becomes `UNKNOWN` |
| Lost passkey | Remove its entry on each executor, use the second key |
| All passkeys lost | Create and pin new keys on the hosts. No network recovery exists |
| Ledger missing, damaged or unreadable | `unavailable`. Run nothing and make no document |

`privilege-broker-approval init-ledger` makes a new ledger. It does not replace a present file, and it asks the person to confirm that no earlier operation is uncertain. An envelope from before has no row in the new ledger, so it cannot run, whatever its times are.

The executor cannot detect an older ledger that a backup or a guest snapshot brought back. It can show a claimed document as `ISSUED`, and it can lack an `UNKNOWN` row. After such a restore, the deployer must stop the executor, move the ledger away and make a new one before the next start.

### 6. The broker

The broker shows the document, computes the challenge from its bytes, calls the browser and carries the assertion. It decides nothing: it stores no ceremony, issues no lease or grant for it, and gives the pinned key no authority. The pinned key is not a broker passkey, so nothing is imported. The page gets the credential IDs from the executor.

Thus the present ceremony and its requirements stay. An executor assertion that is sent to a present route has no stored challenge and is refused.

The broker update has no other broker approval, so the person signs once. A later consumer that also needs a broker grant has two signatures: the present ceremony first, then the one for the executor. The executor then requires both, and the request ID and inputs must agree. One signature for both would need a second challenge format in the ceremony and an exception for an imported key. That is a change of `operation-authorization` and `admin-identity`, and not a part of this design.

### 7. Dependency

| | `webauthn` 3.1.0 (server extra) | Own verifier with `cryptography` |
| --- | --- | --- |
| New packages where the base package is complete | `webauthn`, `cbor2`, `pyasn1`, `pyasn1-modules`, `pyopenssl` | None |
| New packages on the updater host | The same and `cryptography` | `cryptography` and its dependencies |
| CBOR, COSE, attestation | Parsed by the library | Not needed: the pin file has a PEM key |
| Risk | Larger code next to the authority | An own security check can have an error |

Recommended: the own verifier, for `ES256` only, in one module. The tests compare it with `webauthn` 3.1.0. More algorithms follow [#96](https://github.com/mikomiel/privilege-broker/issues/96).

The ledger, the lock and the document use only the standard library. So the updater can import them and holds the lock itself. Only steps 7 to 10 need `cryptography`. The updater runs them as a separate command, as it runs `cosign` today.

That command needs a second environment on the updater host. A person with root installs and updates it from the release files, as for the updater itself. The broker and a broker update do not change it.

### 8. Rules for the first consumer

[#142](https://github.com/mikomiel/privilege-broker/issues/142) has its own design. It must follow these points:

- The claim comes after `_check_work()` in `back_up()`, immediately before the state `open` is saved. An earlier claim uses up the approval when the updater ends with status 3, work in progress.
- The sample timer starts a run 15 minutes after the last one. A document of 300 seconds expires before that. The design needs a longer local lifetime, or a run that waits for the approval or that the approval starts.
- After an interruption, the state file of the updater completes or reverses the update. This is the end of the same operation and not a new one, so the `UNKNOWN` row does not stop it. The row still blocks the next update until `resolve`.
- The ledger is not in the broker database. A restore of that database does not make a used approval valid again.

### 9. Product and deployment

The product has the formats, the verifier, the ledger, one local command and their checks. The deployer owns the pin files, their delivery, the local limits, the keys, the ledger after a restore and the separation of the broker from all of these.

## Failure behaviour and rollback

Every check fails closed. An executor turns the check on in its local configuration, for each action. The broker cannot turn it off. To roll back, a person on the executor host removes the setting. The action then returns to its earlier consent: for the updater, the consent file that root writes. Keep the ledger through a rollback. The present PVE path does not change, so it needs no migration.

## Threats that stay

- A compromised broker can refuse, delay or drop operations, and give a false status. If it reports a success as a failure, the person can approve the same operation again. Only the local limit stops that. The updater refuses a version that is not newer.
- It can show a false text and get any operation inside the local limit.
- **Each touch of a pinned key on the broker origin can approve one operation inside the limit, also a touch for a sign-in.** The page of a compromised broker can use the challenge of an open document, and the browser and the key do not show it. Domain separation does not stop this. Use a separate security key that signs only executor approvals. A sign-in never needs it, so a request for it at sign-in is an alarm.
- Root on the executor or a wrong executor clock defeats the check.
- The first pin depends on the workstation and on the path to the executor.

## Decisions for the maintainer

| # | Decision | Recommendation |
| --- | --- | --- |
| M1 | Require a FIDO2 security key for pinned passkeys, so no synced or phone passkey | Yes. Only this gives a first key without the broker |
| M2 | Use the external `fido2-cred` tool to create the key, with a guide and no own command | Yes. No new Python dependency |
| M3 | Accept only `ES256` for pinned keys, although the broker advises a replacement for it on added passkeys | Yes for version 1. Review with #96 |
| M4 | Own verifier, not the `server` extra | Own verifier |
| M5 | Version 1 has no independent preview, so #143, #404 and free input of #144 stay blocked | Yes. The first consumer does not need it |
| M6 | The pinned key has no authority in the broker. A later consumer with a broker grant has two signatures | Yes. The present ceremony does not change |
| M7 | Block a target while an older operation on it is `UNKNOWN`, until a person runs `resolve` on the executor host | Yes. The person who signs may not know the state |
| M8 | Keep ledger rows of claimed documents without a limit | Yes. The number of rows is small |

## Open questions

- Which authenticators accept a `fido2-cred` credential in the browser, and do some add extension data to an assertion? Task 2 answers both. If no browser accepts it, the trust root needs a new design before product code.
- What exact output does `fido2-cred` give on the supported systems? Task 2.
- How do the document and the envelope travel for each consumer? Each consumer design decides.
