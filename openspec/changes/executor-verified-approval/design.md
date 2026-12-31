## Context

Facts of the present code:

- `core/ceremony.py`: the challenge is SHA-256 of the canonical JSON of `deadline`, `digest`, `nonce`, `purpose` and `subject`. For a PVE approval, `purpose` is `pve-approval`, `subject` is the request ID and `deadline` is 300 seconds after the start of the ceremony.
- `pve/authorization.py`: `digest` covers the ten fields of `CanonicalRequest`, which include `action` and `ct_id`. It covers no node name.
- `pve/service.py`: `approve()` verifies the assertion, stores the lease and then drops the assertion, the nonce and the deadline.
- `pve/worker.py`: the worker copies each member of the lease reply except `signature` into the dispatcher input. `pve/dispatcher.py` ignores an unknown member there, before the signature check.
- `pve/dispatcher.py`: `ClaimStore` has only `lease_id` as its key. The broker selects that value. Two leases for one approval would both run.

So the node proves that the broker signed. It does not prove that a person approved.

## Goal

With the check on, and under the conditions of section 8, a broker that an attacker controls, with all its signing keys, cannot make a node run an operation without a passkey signature by a person over that operation.

The exact promise is: **a person with an approver key signed this operation, and it runs at most once on this node.** It is not "the person saw this text", and not "the person signed just now".

## Recommendation

The node verifies the same assertion that the person gives today. One touch is sufficient.

Rejected for version 1: a document and a nonce that the node makes. It gives recent consent and names the node. But it needs an exchange with the node before the approval. On the SSH path the certificate exists only after the approval, and the broker does not know which node has the container. It also needs a second challenge format, key and signature. It stays the candidate for operations that need a preview from the node.

## Decisions

### 1. Approver key file

```json
{
  "schema": "pve-approver-keys-v1",
  "rp_id": "broker.example.test",
  "origin": "https://broker.example.test",
  "keys": [
    {"credential_id": "<base64url>", "algorithm": "ES256", "public_key": "<PEM>", "label": "key-a"}
  ]
}
```

- The file is a regular file of root with one link. Group and others cannot write it. The dispatcher account can read it.
- Root owns each directory on the path. Group and others cannot write any of them. No part of the path is a symbolic link.
- With the check on, the claim database has the same rules, with one difference: the dispatcher account owns the file and its own directory. Root owns each directory above.
- `algorithm` is `ES256`, `ES384` or `EdDSA` (Ed25519). The type and the curve of the key must agree with it. The input never selects the algorithm.
- Names are closed, and duplicate names or credential IDs are refused. An empty list is refused.

The setting is the option `--approver-keys <path>` in the forced-command wrapper, which root owns. With this option each request needs a proof. A missing or unsafe file refuses each request. The dispatcher reads no such setting from its input, the lease or the environment, so the broker cannot turn the check off. `--check` tests the files and prints that the check is on, with each label and fingerprint. It still ends with the line `check passed`, which the component updater requires. The fingerprint is SHA-256 of the public key in DER form.

### 2. Security keys and the first key

Use at least two FIDO2 security keys with a PIN and `ES256`. Register both in the broker. Pin one and use it only for PVE approvals. Use the other one for sign-in and for everything else. If the first is lost, a person with root pins a replacement.

The broker offers `ES256` for an added passkey only with `PVE_BROKER_PASSKEY_LEGACY_ALGORITHMS=true`, which is off by default. The node accepts what the key registered, if it is in the list of section 1. The broker pages recommend that a person replaces an `ES256` or `EdDSA` passkey. A node accepts a replacement only after a person pins it.

The public key on a broker page is not trusted. The operator reads it from the security key, on a workstation with `libfido2` and direct access to the device:

```sh
fido2-token -L                                  # find <device>
fido2-token -L -k broker.example.test <device>  # find <credential-id>
fido2-token -I -k broker.example.test -i <credential-id> <device>
```

1. Register the key in the browser as usual. Then run the three commands. Type the RP ID; do not copy it from a page.
2. The last command prints the credential ID and the public key in PEM form. Save the PEM as `key.pem`.
3. Change the credential ID from base64 to base64url without padding. Write the entry, and set the algorithm that the key has.
4. Calculate the fingerprint: `openssl pkey -pubin -in key.pem -outform DER | sha256sum`.
5. Bring the file to each node on a path that the broker cannot write. As the dispatcher account, run the dispatcher check of the node guide with the options of the wrapper and `--approver-keys <path>`. Compare the fingerprint. The wrapper itself passes no argument on.

`fido2-token` shows only resident (discoverable) credentials, and the broker asks for one only as `preferred`. If the key has no resident credential for this registration, or cannot list its credentials, take the credential ID and a candidate `key.pem` from the broker and prove them with a local random challenge:

```sh
openssl rand -base64 32 > param
echo broker.example.test >> param
echo <credential-id-in-base64> >> param
fido2-assert -G -p -v -i param <device> > proof
fido2-assert -V -p -v -i proof key.pem es256
```

Use the type of the key in the last command. Exit status 0 proves that the public key belongs to the security key in the hand, so the broker cannot put its own key there. Do not use the `windows://hello` device: it can offer a key of the computer.

The [`fido2-token`](https://developers.yubico.com/libfido2/Manuals/fido2-token.html) and [`fido2-assert`](https://developers.yubico.com/libfido2/Manuals/fido2-assert.html) manuals describe these commands. Nobody has tested them yet with a key that a browser registered. Task 2.1 does this.

Revocation: a person removes the entry on each node. The next request with that key is refused. A revocation in the broker does not reach a node. The deployer makes sure that no configuration tool or snapshot restore brings back an old file, and that the broker has no authority over that tool.

### 3. Approval proof

In `approve()`, after a successful verification, the broker adds one unsigned member `approval_proof` to the stored lease reply, in the same transaction:

```json
{"schema": "pve-approval-proof-v1", "request": {"action": "ct.start", "...": "all ten fields"},
 "deadline": 1798625400, "nonce": "...", "credential_id": "...",
 "authenticator_data": "...", "client_data_json": "...", "signature": "..."}
```

- The signed lease fields do not change. An older worker carries the member, and an older dispatcher ignores it.
- The broker gives the proof only with the lease. So the hold and a withdrawal apply as today.
- Before it stores the approval, the broker refuses an assertion above 4 KiB of authenticator data, 4 KiB of client data or 8 KiB of signature. The complete dispatcher input then stays below its limit of 64 KiB.
- The proof goes into no log, audit event or notification.
- The challenge calculation moves to one module of the base package. The broker and the node both use it. A change of it, or of the 300 seconds of the ceremony, needs a new proof schema.

### 4. Checks of the node

In this order. Steps 1 to 4 are the present checks with two additions, and the order of the present checks does not change.

1. Read the input, at most 64 KiB. With the check on, refuse duplicate names at every level.
2. Verify the form, audience, times and signature of the lease.
3. Check the profile, the local policy, the approver key file (new), the lease lifetime, the arguments digest, the lease scope and the fixed command.
4. If the container is not on this node, answer `not_on_this_node` without a claim. The worker can then try the next node.
5. Check the proof:
   1. Exact names and types, canonical base64url and the size limits of section 3.
   2. The action is one of the six `ct.*` actions. `action` and `ct_id` of the signed request are equal to those of the input.
   3. The digest of the signed request, calculated here, is equal to `request_digest` in the lease.
   4. `deadline - 300 <= now <= deadline + 180` on the clock of the node.
   5. The node calculates the challenge. `purpose` is the constant `pve-approval`, and `subject` is the `approval_id` of the lease.
   6. The credential ID names one key in the approver key file.
   7. Client data: at most 4096 bytes, a JSON object without duplicate names. `type` is `webauthn.get`. `challenge` and `origin` are exact. `crossOrigin` is absent or `false`. `topOrigin` is absent. Other names are permitted, because browsers add them.
   8. Authenticator data: exactly 37 bytes with the hash of the RP ID. User presence (UP) and user verification (UV) are set. The flags BE, BS, AT and ED are clear. The counter is ignored.
   9. The signature is valid over the authenticator data and the SHA-256 of the received client data bytes.
6. Claim the lease ID and the request digest in one durable transaction.
7. With the check on, write the request digest, key label, action and container to the system log (syslog) of the node. Standard error goes to the SSH client, so it is not a log of the node.
8. Run the fixed command and store the result.

A failure in steps 1 to 5 is a refusal, and this input ran nothing. After a refusal the worker tries no other node. So an unsafe key file on one node also stops requests for containers on nodes that the worker would try later.

BE set means that the passkey can be synchronized. The node refuses it. BE clear does **not** prove a security key, because a key of one computer or phone can also have it clear. Only the first-key procedure of section 2 shows that.

The time window is 480 seconds. An honest pickup can end 60 seconds after the deadline, and the certificate then lives 120 seconds. The lease cannot start in the future, so an honest approval needs no margin at the start.

### 5. Single use and unknown result

The claim store gets one nullable column for the request digest, with a unique index. The new dispatcher always writes it, also without the option. Rows are never deleted.

| Event | Behaviour |
| --- | --- |
| Same lease again, while it and the proof are valid | Return the stored result, as today, or answer unknown if there is none. Run nothing |
| Same lease again, after that time | Refusal, as today. The result is no longer available from the node |
| Other lease with a used digest | Run nothing, change no row and answer that the outcome is unknown |
| Second touch for the same request | Same digest, so the same answer |
| End of the process between claim and result | The outcome is unknown. The approval never runs again |
| Claim cannot be written | Refusal. Run nothing |
| Claim database is lost or restored | Stop all access, wait 10 minutes, then start |

A row that an older dispatcher wrote has no digest. The same lease still gets its stored result. Another lease for that approval is not detected, so the wait before the option applies (see [Versions and rollback](#versions-and-rollback)).

The answer to another lease with a used digest is not a refusal. The worker would report a refusal as `refused`, although the approved operation can have run with the first lease.

An unknown result does not block the container. A new request with a new approval can run. The person must check the container first. This is the present behaviour.

The wait of 10 minutes is longer than the time window of 480 seconds. It replaces the 300 seconds of the present node guide.

### 6. Own verifier

The base package on a node has only `cryptography`, and `webauthn` is in the `server` extra. The recommendation is one small own module, because the key is a PEM key and no CBOR, COSE or attestation is necessary. The risk is an error in our own check. So the tests compare it with `webauthn` on the same assertions.

### 7. Delivery paths and later consumers

| Consumer | State |
| --- | --- |
| SSH dispatcher, six `ct.*` actions | Version 1 |
| Pull executor | Blocked. The signed digest does not cover `proposal_json`, `arguments_digest`, `target_kind` or `target_id` |
| [#404](https://github.com/mikomiel/privilege-broker/issues/404) node operations | Blocked until an independent preview exists. A wrong operation affects all guests |
| [#143](https://github.com/mikomiel/privilege-broker/issues/143) policy change | Blocked until an independent preview exists. It moves the limit itself |
| [#144](https://github.com/mikomiel/privilege-broker/issues/144) Ansible operation | Can use the key file rules and the verifier later. It needs its own signed request with the operation, source revision and inputs. Free input also needs an independent preview |
| [#142](https://github.com/mikomiel/privilege-broker/issues/142) broker update | Not a consumer. The consent file that only root writes is stronger |

No route creates pull requests yet, so the change there is cheap now. Before the first one, define a new signed request with its own schema name, `target_kind`, `target_id`, `arguments_digest` and the node. The ceremony must use its digest. The claim reply then carries the signed request and the proof beside the grant. The executor uses the same verifier and key file rules, and its option is in its local configuration. The separate schema makes sure that one proof is valid for only one path.

### 8. Conditions on the node

- Only the dedicated SSH service with `ForceCommand` trusts the user CA of the broker. No other SSH service on the node trusts it. No other route leads to the dispatcher account. Without this, the broker could use the `sudo` rules without the dispatcher.
- Container numbers are unique over all nodes that pin a key for the same RP ID. The signature names no node, so equal numbers would let one approval run once on each node.
- Do not move a container to another node within 10 minutes after the last operation that ran for it. The time of the approval is not sufficient, because a compromised broker can run an old approval late.
- No other executor on the node changes anything for this broker without this check. This includes a pull executor (section 7) that trusts only a signature of the broker.
- The clock is synchronized, as the lease check needs today.

### 9. Product and deployment

The product owns the formats, the verifier, the claim store, `--check`, the sample files and the guide. The deployer owns the approver key files and their delivery, the security keys and PINs, the local policy, the `sudo` rules, the SSH service, the clocks, the container numbers and the wait after a restore.

## Versions and rollback

| Broker | Worker, bridge | Dispatcher | Result |
| --- | --- | --- | --- |
| New | Old or new | Old, or new without the option | Works as today, without the new protection |
| New | Old or new | New with the option | The check is on |
| Old | Any | New with the option | Each request is refused |
| Any | Any | Old with the option in the wrapper | The dispatcher does not start, so nothing runs. The worker reports `uncertain` |

The bridge does not see the proof. The broker does not know which nodes have the check on, because the dispatcher reports no version.

Order: broker, then the dispatcher on each node, then the key file and the option. Before a person turns the option on, stop all access for 10 minutes. An approval that ran with an older dispatcher has no digest in the claim store. If the broker was honest, that approval is then too old.

The sample wrapper does not have the option. A person who installs the node files again adds it again. If not, the check is off without an error.

To go back, a person with root removes the option first. The component updater runs the check of the other version with the options of the wrapper, so an older version fails that check while the option is there. If the updater cannot run the check, the older dispatcher does not start. Keep the claim database: an older dispatcher can use it. Before a return to a broker without the proof, remove the option on each node.

## Threats that stay

A compromised broker can still do these things:

- **Show a false text.** It can get a signature for another operation that the node policy permits. The policy and the `sudo` rules are the real limit. The system log of the node shows afterwards what ran; it stops nothing.
- **Use another touch.** Each touch and PIN of a pinned key on the broker origin can approve one operation, also at sign-in. Insert the separate key only for a PVE approval. This is a habit and not a technical control.
- **Keep an approval for later.** The broker selects the deadline, and an assertion does not say when the person made it. The window limits its width, not the age of the consent.
- **Ignore hold, withdrawal and expiry.** These are states of the broker. The node cannot see them. They protect against a mistake of a person with an honest broker. A denial makes no signature, but a broker can keep a signature, show that the approval failed and run it after the person denies the request.
- **Give a false status.** A person can then approve the operation again with a new request. Check the container first.
- **Refuse or delay operations, and give false values for the requester, reason and source.** The node makes no decision with these values. The broker also selects the lease ID, from which the snapshot name comes. The retention of a prune comes from the node policy, also if the page shows another value.

After a suspected compromise: stop all access, replace the lease key and the user CA key on each node, and replace each pinned key. If the pinned key stays, the approvals that the attacker kept become usable again at a later compromise.

Root or the dispatcher account on the node, a wrong clock, and an error in the first-key procedure also defeat the check.

## Decisions for the maintainer

| # | Decision | Recommendation |
| --- | --- | --- |
| M1 | Accept the promise "signed once", without proof of recent consent or of the text that the person saw | Yes, for the six `ct.*` actions only. If recent consent is necessary, this design is not sufficient |
| M2 | Accept that no signature names the node, with unique container numbers as a rule | Yes for version 1. Add the node to the next signed request |
| M3 | Pin one key that signs only PVE approvals, and use another key for the rest | Yes. A second pinned key is a spare, but its other touches could then approve an operation |
| M4 | Accept `ES256`, `ES384` and `EdDSA`, and refuse BE | Yes. `ES256` alone would refuse keys that the broker registers by default |
| M5 | Read the first key from the security key, not from the broker | Yes, if task 2.1 confirms the procedure |
| M6 | Send the proof as an unsigned member of the lease reply | Yes. It needs no schema step and no worker change |
| M7 | Own verifier, not the `server` extra | Yes, with comparison tests |
| M8 | Keep #404 and #143 blocked, and keep the consent file for #142 | Yes |

## Open questions

- Does each type of security key give its public key with `fido2-token`, or is the second procedure necessary? For the second one, the broker needs a command that exports the candidate key. Task 2.1.
- Is the authenticator data always 37 bytes with ED clear, in each browser and device that a person uses for approvals? If not, change step 5.8 before product code. Task 2.2.
- Which algorithm does each key register with the present broker settings? Task 2.1.
- When do `ML-DSA` keys become possible as approver keys? The `libfido2` manual does not name them. [#96](https://github.com/mikomiel/privilege-broker/issues/96).
