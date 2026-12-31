// Prototype of the approval page (design sections 1 to 4). No dependency, no request to any server.
'use strict';
(() => {
  const EFFECTS = {
    'ct.start': () => 'Starts the container.',
    'ct.stop': () => 'Stops the container immediately, without a graceful shutdown of the guest.',
    'ct.reboot': () => 'Reboots the container.',
    'ct.shutdown': () => 'Shuts the container down gracefully.',
    'ct.snapshot': () => 'Takes a snapshot of the container.',
    'ct.snapshot_prune': days => `Deletes broker-* snapshots of the container that are older than ${days} days.`,
  };
  // The ten fields of CanonicalRequest, each with its smallest and largest length in code points.
  const TEXTS = {reason: [1, 500], requester: [1, 100], self_reported_hostname: [0, 255], observed_source_ip: [],
    mtls_identity: [], request_nonce: [], ssh_public_key: [], ssh_fingerprint: []};
  const REQUEST = ['action', 'ct_id', ...Object.keys(TEXTS)];
  const DOCUMENT = ['schema', 'request_id', 'request', 'deadline', 'nonce', 'credential_ids'];
  const UUID = /^[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}$/;
  // The same characters as visible_text in privilege_broker/core/text.py.
  const UNSEEN = new RegExp('[⟦⟧\\u034f\\u115f\\u1160\\u17b4\\u17b5\\u180b-\\u180f\\u2800\\u3164\\ufe00-\\ufe0f'
    + '\\uffa0\\u{e0100}-\\u{e01ef}]|(?! )[\\p{Cc}\\p{Cf}\\p{Cn}\\p{Co}\\p{Cs}\\p{Zl}\\p{Zp}\\p{Zs}]', 'gu');

  const need = (ok, what) => { if (!ok) throw new Error(`Refused: ${what}`); };
  const visible = text => text.replace(UNSEEN,
    char => `⟦U+${char.codePointAt(0).toString(16).toUpperCase().padStart(4, '0')}⟧`);
  const toBase64 = bytes => btoa(String.fromCharCode(...new Uint8Array(bytes)));
  const toBase64url = bytes => toBase64(bytes).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
  function fromBase64url(text) {
    need(typeof text === 'string' && /^[A-Za-z0-9_-]+$/.test(text) && text.length % 4 !== 1, 'not base64url');
    const bytes = Uint8Array.from(atob(text.replace(/-/g, '+').replace(/_/g, '/')), char => char.charCodeAt(0));
    need(toBase64url(bytes) === text, 'base64url is not canonical');
    return bytes;
  }

  function canonicalJson(value) {
    if (typeof value === 'string') {
      need(!/\p{Cs}/u.test(value), 'lone surrogate');
      // Without the u flag, each UTF-16 code unit matches alone, as in Python with ensure_ascii.
      return JSON.stringify(value).replace(/[\u007f-\uffff]/g,
        unit => `\\u${unit.charCodeAt(0).toString(16).padStart(4, '0')}`);
    }
    if (typeof value === 'number') {
      need(Number.isSafeInteger(value), 'not a safe integer');
      return String(value);
    }
    need(value !== null && typeof value === 'object' && !Array.isArray(value), 'wrong type');
    return `{${Object.keys(value).sort().map(name => `${canonicalJson(name)}:${canonicalJson(value[name])}`)}}`;
  }

  const exact = (value, names) => need(value !== null && typeof value === 'object' && !Array.isArray(value)
    && Object.keys(value).sort().join() === [...names].sort().join(), 'unknown or missing name');
  const checkDeadline = deadline => {
    const now = Math.floor(Date.now() / 1000);
    need(deadline >= now, 'the deadline is in the past');
    need(deadline <= now + 330, 'the deadline is too far ahead');
  };

  function read(fragment) {
    const bytes = fromBase64url(fragment);
    let input;
    // The text of a parse error has a part of the input, so the page does not show it.
    try {
      input = JSON.parse(new TextDecoder('utf-8', {fatal: true}).decode(bytes));
    } catch {
      need(false, 'not UTF-8 JSON');
    }
    exact(input, DOCUMENT);
    exact(input.request, REQUEST);
    const {request, deadline} = input;
    need(input.schema === 'pve-approval-page-v1', 'schema');
    need(typeof input.request_id === 'string' && UUID.test(input.request_id), 'request_id');
    need(typeof request.action === 'string' && Object.hasOwn(EFFECTS, request.action), 'action');
    need(Number.isSafeInteger(request.ct_id) && request.ct_id > 0, 'ct_id');
    for (const [name, [least, most]] of Object.entries(TEXTS)) {
      const text = request[name];
      need(typeof text === 'string' && !/\p{Cs}/u.test(text), name);
      need(most === undefined || ([...text].length >= least && [...text].length <= most), `length of ${name}`);
    }
    need(Number.isSafeInteger(deadline) && deadline > 0, 'deadline');
    checkDeadline(deadline);
    fromBase64url(input.nonce);
    need(Array.isArray(input.credential_ids) && input.credential_ids.length > 0, 'credential_ids');
    input.credential_ids.forEach(fromBase64url);
    return input;
  }

  async function challenge({request, deadline, nonce, request_id}) {
    const sha256 = async value => new Uint8Array(
      await crypto.subtle.digest('SHA-256', new TextEncoder().encode(canonicalJson(value))));
    const digest = Array.from(await sha256(request), byte => byte.toString(16).padStart(2, '0')).join('');
    return sha256({deadline, digest, nonce, purpose: 'pve-approval', subject: request_id});
  }

  function start() {
    const element = id => document.getElementById(id);
    const say = text => { element('status').textContent = text; };
    const action = (id, task) => {
      element(id).onclick = () => task().catch(error => say(String(error.message || error)));
    };
    globalThis.addEventListener?.('hashchange', () => location.reload());
    try {
      const config = globalThis.APPROVAL_PAGE_CONFIG;
      const {broker_origin: origin, snapshot_retention_days: days} = config;
      need(new URL(origin).origin === origin && Number.isSafeInteger(days) && days > 0, 'page configuration');
      const fragment = location.hash.slice(1);
      if (!fragment) return offerKey(element, say, action);
      const input = read(fragment);
      const {request} = input;
      element('action').textContent = request.action;
      element('container').textContent = String(request.ct_id);
      element('effect').textContent = EFFECTS[request.action](days);
      element('requester').textContent = visible(request.requester);
      element('reason').textContent = visible(request.reason);
      element('source').textContent = visible(request.observed_source_ip);
      const details = {request_id: input.request_id, deadline: new Date(input.deadline * 1000).toISOString()};
      for (const name of REQUEST.slice(4)) details[name] = request[name];
      for (const [name, text] of Object.entries(details)) {
        const [term, value] = [document.createElement('dt'), document.createElement('dd')];
        [term.textContent, value.textContent] = [name, visible(String(text))];
        element('details').append(term, value);
      }
      element('approval').hidden = false;
      action('approve', async () => {
        checkDeadline(input.deadline);
        const credential = await navigator.credentials.get({publicKey: {
          challenge: await challenge(input), rpId: location.hostname, userVerification: 'required',
          allowCredentials: input.credential_ids.map(id => ({type: 'public-key', id: fromBase64url(id)})),
        }});
        const response = {};
        for (const name of ['authenticatorData', 'clientDataJSON', 'signature']) {
          response[name] = toBase64url(credential.response[name]);
        }
        const id = toBase64url(credential.rawId);
        const reply = {id, rawId: id, type: 'public-key', response};
        // The only way out of this page: a top-level navigation to the configured broker origin.
        location.assign(`${origin}/v1/broker/requests/${input.request_id}/approval#`
          + toBase64url(new TextEncoder().encode(JSON.stringify(reply))));
      });
    } catch (error) {
      say(String(error.message || error));
    }
  }

  function offerKey(element, say, action) {
    element('new-key').hidden = false;
    action('make', async () => {
      const random = () => crypto.getRandomValues(new Uint8Array(32));
      const credential = await navigator.credentials.create({publicKey: {
        rp: {id: location.hostname, name: 'PVE approval'},
        user: {id: random(), name: 'approver', displayName: 'PVE approver'},
        challenge: random(), pubKeyCredParams: [{type: 'public-key', alg: -7}], attestation: 'none',
        authenticatorSelection: {authenticatorAttachment: 'cross-platform', userVerification: 'required',
          residentKey: 'discouraged', requireResidentKey: false},
      }});
      // Byte 32 holds the flags. 0x08 is BE, backup eligibility.
      need(!(new Uint8Array(credential.response.getAuthenticatorData())[32] & 0x08), 'this key can be copied (BE)');
      need(credential.response.getPublicKeyAlgorithm() === -7, 'the key is not ES256');
      const lines = toBase64(credential.response.getPublicKey()).match(/.{1,64}/g).join('\n');
      element('pem').textContent = `-----BEGIN PUBLIC KEY-----\n${lines}\n-----END PUBLIC KEY-----\n`;
      element('id-base64').textContent = toBase64(credential.rawId);
      element('id-base64url').textContent = toBase64url(credential.rawId);
      say('Key made. It is not proved yet.');
    });
  }

  globalThis.ApprovalPage = {canonicalJson, visible};
  if (typeof document !== 'undefined') start();
})();
