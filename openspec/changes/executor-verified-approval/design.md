## Context

- `core/ceremony.py`: the challenge is SHA-256 of the canonical JSON of `deadline`, `digest`, `nonce`, `purpose` and `subject`. For PVE: 300 seconds after the start, the request digest, a nonce, `pve-approval` and the request ID.
- `pve/authorization.py`: the request digest covers the ten fields of `CanonicalRequest`, with `action` and `ct_id` but no node name.
- `pve/service.py`: `BrokerStore.approve` verifies the assertion, stores the lease and drops the assertion, nonce and deadline.
- `pve/worker.py` copies each member of the lease reply except `signature` into the dispatcher input. `parse_request` in `pve/dispatcher.py` ignores an unknown member.
- `ClaimStore` in `pve/dispatcher.py` has only `lease_id` as its key. The broker selects it, so two leases for one approval would both run.

So a node proves that the broker signed, not that a person approved. The broker also serves the page that the person reads.

## Goal

With the check on, and under the conditions of sections 9 and 10, a compromised broker with all its keys cannot make a node run an operation that was not signed on the approval page.

The promise is: **a person with an approver key signed this action and container on the approval page, not more than 510 seconds before it runs, and it runs at most once on this node.** It needs an honest page and correct clocks on the device and the node. It is not "the person read the page".

## Recommendation

The node verifies the assertion of the person, who signs on a small static page that the broker cannot change.

Rejected for version 1: a challenge from the node. The broker does not know the node of a container, and on SSH the certificate exists only after the approval.

## Decisions

### 1. Approval page

The page has its own host name, for example `approve.example.test`. Its RP ID is exactly that host name, never a parent domain. So a page of the broker cannot use the approver credentials, and a touch at broker sign-in is worthless to a node. The node also checks the exact origin. No other site runs on this host name or below it, and it serves no `/.well-known/webauthn`.

The page is static, without session, cookie, storage, service worker, external script or background request. The product releases its HTML, script and style with a digest. The deployer adds one configuration script with two values: the broker origin and `snapshot_retention_days`. The server sends these headers:

- `Content-Security-Policy: default-src 'none'; script-src 'self'; style-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'`
- `Cross-Origin-Opener-Policy: same-origin`, `Referrer-Policy: no-referrer`, `X-Content-Type-Options: nosniff`, `Cache-Control: no-store` and `Strict-Transport-Security: max-age=31536000`
- `Permissions-Policy: publickey-credentials-create=(self), publickey-credentials-get=(self)`

The page gets the request in the URL fragment, as base64url of UTF-8 JSON:

```json
{"schema": "pve-approval-page-v1", "request_id": "<uuid>",
 "request": {"action": "ct.start", "ct_id": 101, "...": "eight more"},
 "deadline": 1798625400, "nonce": "<base64url>", "credential_ids": ["<base64url>"]}
```

1. It checks exact names and types: a UUID, one of the six `ct.*` actions, positive safe integers, well-formed Unicode and the broker limits for reason (500), requester (100) and host name (255) in code points.
2. It refuses a `deadline` in the past or more than 330 seconds ahead: 300 of the ceremony and 30 for clock error.
3. It shows the action and container number large, and requester, reason and source under "Claims of the broker - not verified". For each action it has a fixed text of the effect. For `ct.snapshot_prune` this text has the retention of the page configuration, not a value of the broker. The other fields are in a details part. Claims are inert text in their own box, which cannot cover the action or container number. Control and direction characters are made visible.
4. On the click it checks the deadline again, calculates the digest and challenge from the shown values and asks for user verification.

It never takes a digest or challenge from its input. So with an honest page, a kept approval is usable only in the time window of the node.

### 2. Canonical JSON in JavaScript

`canonical_json` in `core/canonical.py` is `json.dumps` with `separators=(",", ":")`, `sort_keys=True` and `ensure_ascii=True`. The page writes the same bytes:

- No white space. The names are fixed ASCII names in sorted order.
- Each string is `JSON.stringify(text)`, and then each UTF-16 code unit from U+007F becomes `\u` with four lower-case hex digits. This gives the Python form, also for DEL and surrogate pairs. Neither side escapes `/`.
- A lone surrogate is refused, as in a request body of the broker.
- Numbers are integers up to 2^53 - 1.

A difference gives another challenge, so the node refuses. It cannot give another approval, because no string value can change the structure.

Python and JavaScript tests read one file, `tests/vectors/pve-approval-challenge-v1.json`. It covers each rule above, control characters, U+2028 and text that looks like JSON.

### 3. Transport

The present routes stay. The assertion travels by top-level navigation:

1. On "Approve", the broker approval page (`GET /v1/broker/requests/{id}/approval`) calls `GET .../approval/options` (`broker_approval_options`, `begin_authentication`). With the setting of section 4, this returns the document of section 1. `ceremony.begin` must also give the nonce.
2. The broker page, which has the page origin from the broker, navigates there with the document in the fragment.
3. The approval page navigates to the broker approval page of that request on its configured broker origin, with the assertion in the fragment, as base64url of UTF-8 JSON: `{id, rawId, type, response: {authenticatorData, clientDataJSON, signature}}`. The binary values are base64url. There is no user handle.
4. The broker page removes the fragment from the history and posts `{credential}` to `POST .../approval` (`broker_approve`, `BrokerStore.approve`). `decision` finds the ceremony by the challenge, as today.

`broker_approve` needs the exact broker `Origin` and a passkey, but no session cookie, so `SameSite` does not matter. A post from the approval page would need a new route, CORS and network access for the page. Navigation needs no popup or frame. A forged link does nothing without a valid assertion.

### 4. Approver keys

The broker and the nodes read one file format:

```json
{"schema": "pve-approver-keys-v1", "rp_id": "approve.example.test",
 "origin": "https://approve.example.test", "snapshot_retention_days": 14,
 "keys": [{"credential_id": "<base64url>", "public_key": "<PEM>",
           "label": "main", "admin": "<admin ID>"}]}
```

The only algorithm is `ES256`: WebAuthn requires `getPublicKey()` to give such a key, but not an `ES384` key. Names are closed. Duplicate JSON names, a duplicate credential ID or public key and an empty list are refused. `rp_id` must be exactly the host name of `origin`. A key fingerprint is SHA-256 of the DER public key.

**Node.** File and claim database follow the ownership rules of the spec. With the check on, a missing claim database is a refusal and not a new database, because lost claims permit a second run. So the dispatcher gets one command, `--create-claims`, which makes an empty database only where none exists. The guide uses it once on a new node. The option `--approver-keys <path>` in the forced-command wrapper of root turns the check on. No input, lease or environment value can turn it off. A missing or unsafe file refuses each request. `--check` prints that the check is on, with each label and fingerprint, and keeps its last line `check passed`, which the updater requires.

**Broker.** The setting `PVE_BROKER_APPROVER_KEYS_FILE` names a file of this format. A key approves only while `admin` is the ID of an active admin, and the approval records that admin; the host `list` command must show the ID. Neither an approver key nor a sign-in passkey can do the work of the other. The ceremony stays. For each PVE approval, the broker reads the file, checks key and admin in the approval transaction and verifies with the module of the node, without user handle or counter. A missing or invalid file refuses each PVE approval, with no fallback to sign-in passkeys. The broker also refuses to approve `ct.snapshot_prune` when the retention in its policy is not `snapshot_retention_days` of the file.

**New key.** Without a fragment, the page offers to make one: a security key, `ES256`, user verification, resident key discouraged. It refuses a credential with BE set, and shows the public key as PEM and the credential ID, also in standard base64. The page is not trusted for this key: the person proves it on a workstation that neither the broker nor a requesting agent can change. Type the RP ID; do not copy it from a page.

```sh
openssl rand -base64 32 > param
echo approve.example.test >> param
echo <credential-id-in-base64> >> param
fido2-assert -G -p -v -i param <device> > proof
fido2-assert -V -p -v -i proof key.pem es256
```

Exit status 0 proves that `key.pem` belongs to the security key in the hand. Do not use the `windows://hello` device, which can offer a key of the computer. See the [`fido2-assert` manual](https://developers.yubico.com/libfido2/Manuals/fido2-assert.html). On Windows, use an elevated terminal, give `param` LF line ends, and take the tools from the libfido2 1.16.0 archive: the 1.17.0 archive has none. Task 2.1 confirmed this on Windows with two keys that a browser registered.

The person writes the key file and copies it to the broker and each node on a path that neither of them can change. Each entry that `--check` prints must be a proved key, with no extra entry. The broker file must have the SHA-256 of the written file. Pin a main and a spare security key; they can also hold sign-in passkeys. To revoke, remove the entry at the broker and on each node; removal of an admin stops the key at the broker only. No configuration tool or snapshot restore may bring back an old file.

A synced passkey has BE set and stays refused, so a phone needs a security key.

### 5. Approval proof

With the setting, after a successful verification, `approve` adds one unsigned member `approval_proof` to the stored lease reply, in the same transaction:

```json
{"schema": "pve-approval-proof-v1", "request": {"action": "ct.start", "...": "all ten fields"},
 "deadline": 1798625400, "nonce": "...", "credential_id": "...",
 "authenticator_data": "...", "client_data_json": "...", "signature": "..."}
```

- The signed lease fields do not change. Older workers and dispatchers work.
- The broker gives the proof only with the lease, so hold and withdrawal apply as today.
- It refuses an assertion above 4 KiB of authenticator data, 4 KiB of client data or 8 KiB of signature. The dispatcher input then stays below 64 KiB.
- The proof goes into no log, audit event or notification.
- The challenge calculation moves to the base package. A change of it, or of the 300 seconds, needs a new proof schema.

### 6. Checks of the node

New parts are marked.

1. Read at most 64 KiB. New: refuse duplicate names at every level.
2. Verify the form, audience, times and signature of the lease.
3. Check the profile, policy, approver key file (new), lease lifetime, arguments digest, lease scope and fixed command.
4. If the container is not on this node, answer `not_on_this_node` without a claim.
5. New, the proof:
   1. Exact names and types, canonical base64url and the size limits of section 5.
   2. A `ct.*` action. `action` and `ct_id` of the signed request equal those of the input.
   3. For `ct.snapshot_prune`, the retention in the node policy equals `snapshot_retention_days` of the key file. So the node never deletes by another limit than the one that the deployer gave to the page.
   4. The digest of the signed request, calculated here, equals `request_digest` in the approval binding of the lease.
   5. `deadline - 300 <= now <= deadline + 180` on the node clock.
   6. Calculate the challenge, with the constant `pve-approval` and the `approval_id` of the lease as subject.
   7. The credential ID names one pinned key.
   8. Client data: at most 4096 bytes, a JSON object without duplicate names. `type` is `webauthn.get`. `challenge` and `origin` are exact. `crossOrigin` is absent or `false`. `topOrigin` is absent. Other names are permitted.
   9. Authenticator data: exactly 37 bytes with the hash of the RP ID. UP and UV are set. BE, BS, AT and ED are clear. The counter is ignored.
   10. The `ES256` signature is valid over the authenticator data and the hash of the received client data bytes.
6. New: claim the lease ID and request digest in one durable transaction.
7. New: write request digest, key label, action and container to syslog.
8. Run the fixed command and store the result.

A failure in steps 1 to 5 is a refusal, and the worker tries no other node. An honest pickup can end 60 seconds after the deadline, and the certificate then lives 120 seconds.

The base package of a node has only `cryptography`; `webauthn` is in the `server` extra. So the verifier is one small own module.

### 7. Single use and unknown result

The claim store gets one nullable column for the request digest, with a unique index. The new dispatcher always writes it, also without the option. Rows are never deleted. "Same lease" means the same lease ID and the same request digest.

| Event | Behaviour |
| --- | --- |
| Same lease again, while it and the proof are valid | Stored result, or unknown if there is none |
| Same lease again, later | Refusal, as today |
| Other lease or second touch with a used digest, or a used lease ID with another digest | Run nothing, change no row, answer unknown |
| Process ends between claim and result | Unknown. The approval never runs again |
| Claim cannot be written | Refusal |
| Claim database lost or restored | Stop all access, wait 10 minutes, run `--create-claims` if the database is lost, then start |

A used digest is not a refusal, because the operation can have run. After an unknown result, check the container, then make a new request.

### 8. Which approvals use the page

The six `ct.*` actions of the SSH dispatcher. UniFi and sign-in stay on the broker: no executor behind them checks a passkey, so the page would add nothing.

Without the setting, everything works as today. With it, each PVE approval uses the page, also for a node without the check, which ignores the proof. The broker cannot know which nodes check, because the dispatcher reports no version.

On a node without the check, a prune is as sure as today: the page shows the retention of the broker policy, and the node uses its own policy. Only the check on the node (step 5.3) makes a difference between them impossible. To change the retention, stop prune requests, then change the page, each key file, the broker policy and each node policy.

**No node name or deployment identifier in the signed request now.** With one page per broker, the RP ID identifies the deployment. A node name needs a map from containers to nodes that the broker does not have. Unique container numbers replace it until the next request version.

### 9. Hosting of the page

- The broker, its deployment path, reverse proxy, DNS or ACME credentials and the agents that send requests have no write access to the page files, the DNS record of the page or its hosting account. None of them can read or use a key of a certificate that is valid for the page name, also a wildcard, or change how the approving devices resolve that name.
- The page is not on the host of the broker or behind its proxy. A DNS credential often covers a whole zone; then the page needs another zone.
- No host feature rewrites the page.
- After each publication and on a schedule, the deployer compares the delivered bytes and headers with the release and the expected configuration script, and checks that `/.well-known/webauthn` returns 404. A host can send other bytes to other clients, so this is not a proof.

| | Static or edge hosting service | Small separate server |
| --- | --- | --- |
| Who can change the content | Account owners, deploy tokens, the provider | Root, its deployment path, the machine provider |
| Response headers | Only if the service permits them; if not, do not use it | Full control |
| TLS key | Provider | Deployer |
| Patching | Provider | Deployer |
| Provider trust | The provider can change the page | The machine provider can, with more effort |

Recommendation: a hosting service with its own account and strong sign-in, if it sets the headers. Select the final host name first: a change of the name makes each approver key useless.

**Publication.** The release has the page files, a digest and a provenance record. A person compares them and publishes from a device on which no requesting agent runs. A deploy token is the right to change the page, so it is never on the broker, an agent host or in a CI job. Preview host names are off.

**Limits on who can open the page** are optional: a sign-in at the hosting service, an address or VPN rule, or a client certificate. They do not limit who can change the page, and neither broker nor node takes them as an approval. The sign-in page must have another origin and RP ID, because each script on the page origin can ask for an approval signature. On the page host, only the hosting provider, which can change the page anyway, may answer the return from the sign-in. The sign-in must keep the URL fragment (task 2.2), and the scheduled check needs its own read access. Each limit can also stop an approval, for example from a phone on another network. A private tunnel is only for a separate server, outside the networks of the broker and the agents.

Example: static files on Cloudflare Workers in a separate account, with Cloudflare Access as the optional sign-in.

The limits:

- If one party controls broker and page, the protection falls back to the level without the page, and the node cannot detect it.
- A compromised page alone has no lease key and runs nothing. But if the attacker also has the ceremony data of a request, the page can show another operation and get a signature for that request. An honest broker accepts it.
- The security key itself shows no text.
- If the page is not reachable, there are no PVE approvals.

### 10. Conditions on the node

- Only the dedicated SSH service with `ForceCommand` trusts the user CA of the broker, and no other route leads to the dispatcher account. Without this, the broker could use the `sudo` rules without the dispatcher.
- Container numbers are unique over all nodes that pin the same RP ID, or one approval could run on each.
- Do not move a container within 10 minutes after the last operation that ran for it.
- No other executor on the node acts for this broker without this check.
- The clock is synchronized.

## Versions and rollback

| Broker | Dispatcher | Result |
| --- | --- | --- |
| New, without the setting | Old, or new without the option | As today |
| New, with the setting | Old, or new without the option | Approval on the page, no node check. The broker compares the prune retention |
| New, with the setting | New with the option | The check is on |
| Old, or without the setting | New with the option | Each request is refused |
| Any | Old with the option | The dispatcher does not start. The worker reports `uncertain` |

Order: publish the page; make and prove the keys; update the broker and set the file; then for each node the dispatcher, key file and option. Before the option, stop all access for 10 minutes: an approval that an older dispatcher ran has no digest.

To go back, remove the option on each node first, then the broker setting. While the option is there, the updater refuses an older version. The broker has no database step. An older dispatcher can use the claim database; keep it. The sample wrapper has no option, so a new installation of the node files turns the check off without an error.

## Threats that stay

A compromised broker can still:

- **Send another operation to the page.** The person must read the action and the container number. False claims can persuade. Node policy and `sudo` rules are the real limit.
- **Run an approval late**, within the window, also during a hold or after a denial or withdrawal. These are states of the broker.
- **Give a false status.** A person can then approve again. Check the container first.
- **Refuse or delay operations**, and select the lease ID, from which the snapshot name comes.

A compromised device or browser of the person can show other text. Root or the dispatcher account on a node, a wrong clock and an error in the key proof also defeat the check.

After a suspected compromise: stop all access, replace the lease key, user CA key and each pinned key, and check the page. A compromised page can leave a service worker in a browser. So use a new host name, or delete the site data and cache of the page on each approving device.

## Alternatives and prior art

- **Trusted broker.** [Boundary](https://developer.hashicorp.com/boundary/docs/secure/security-model) excludes a compromised controller from its threat model, and [Vault](https://developer.hashicorp.com/vault/docs/internals/security) excludes memory analysis of a running server.
- **Sign on a page of the broker.** The broker could show a false text, and each touch at sign-in could approve an operation.
- **OpenSSH SSHSIG with a FIDO key.** No practical use from a phone. The `allowed_signers` options that make `ssh-keygen -Y verify` require touch and PIN exist only since [OpenSSH 10.7](https://www.openssh.org/txt/release-10.7). It still needs its own replay and scope checks.
- **[Secure Payment Confirmation](https://www.w3.org/TR/secure-payment-confirmation/).** For payments only. It calls operation data in the challenge a misuse of that field. So our challenge format is a convention of this product, not a standard function of WebAuthn.
- **Precedents.** [sudo-approve](https://github.com/stanleysvk87/sudo-approve) v2 verifies on the host, but its backend serves the page; a small project without a known audit. [Turnkey stamps](https://docs.turnkey.com/api-reference/overview/stamps): the service verifies a client signature over the exact request. [ginaos](https://github.com/jpzk/ginaos/blob/main/specs/trusted-display.md) has a separate approval origin with a shared RP ID and an origin check; a small project, not audited.
- **Why an independent display.** In the [Bybit incident](https://www.sygnia.co/blog/sygnia-investigation-bybit-hack), a changed hosted script showed a normal transaction while the signers signed another one. So the page needs its own owner and a byte check.

## Decisions for the maintainer

| # | Decision | Recommendation |
| --- | --- | --- |
| M1 | Accept the promise, without proof that the person read the page | Yes, for the six `ct.*` actions only |
| M2 | No node name or deployment identifier in version 1 | Yes, with one page per broker and unique container numbers |
| M3 | Approver keys in a deployer file, not in the broker database | Yes. Sign-in passkeys then no longer approve PVE |
| M4 | `ES256` only, and refuse BE | Yes |
| M5 | Make the key on the page and prove it with `fido2-assert` | Yes; task 2.1 confirmed it on Windows |
| M6 | Send the proof as an unsigned member of the lease reply | Yes |
| M7 | Own verifier for broker and node | Yes, with comparison tests |
| M8 | Keep #404 and #143 blocked, and the broker update ([#142](https://github.com/mikomiel/privilege-broker/issues/142)) on its consent file that only root writes | Yes |

## Open questions

- Do USB and NFC keys with a PIN work on each phone and browser, with 37 bytes of authenticator data and ED clear? If not, change step 5.9. Task 2.2.
- Is a container number enough for a person, or must the page configuration map numbers to names?
- When can `ML-DSA` keys be approver keys? [#96](https://github.com/mikomiel/privilege-broker/issues/96).
