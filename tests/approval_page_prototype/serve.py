"""Trial server for one person on their own computer: ``python3 serve.py``, then http://localhost:8765/trial.

It listens on loopback only, keeps public keys in memory, writes nothing and knows no broker.
The page is on http://localhost:<port>. A second origin, http://127.0.0.1:<port>, plays the broker.
"""

from __future__ import annotations

import argparse
import base64
import html
import json
import secrets
import time
import uuid
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlsplit

HERE = Path(__file__).parent
ACTIONS = ("ct.start", "ct.stop", "ct.reboot", "ct.shutdown", "ct.snapshot", "ct.snapshot_prune")
#: The headers of design section 1. On http, Strict-Transport-Security has no effect: a browser ignores it.
HEADERS = {
    "Content-Security-Policy": "default-src 'none'; script-src 'self'; style-src 'self'; base-uri 'none'; "
    "form-action 'none'; frame-ancestors 'none'",
    "Cross-Origin-Opener-Policy": "same-origin",
    "Referrer-Policy": "no-referrer",
    "X-Content-Type-Options": "nosniff",
    "Cache-Control": "no-store",
    "Strict-Transport-Security": "max-age=31536000",
    "Permissions-Policy": "publickey-credentials-create=(self), publickey-credentials-get=(self)",
}
TYPES = {"html": "text/html", "js": "text/javascript", "css": "text/css"}

START = """<!doctype html><meta charset="utf-8"><title>Trial</title>
<p>1. <a href="/" target="_blank">Make a key</a>. 2. Paste its values here.</p>
<form action="/trial/start">
<p>Credential ID <input name="credential_id" size="90" required></p>
<p>Public key<br><textarea name="pem" rows="5" cols="70"></textarea></p>
<p><select name="action">%s</select> <button>Open the approval page</button></p>
</form>"""

RESULT = """<!doctype html><meta charset="utf-8"><title>Trial result</title>
<p>Public key<br><textarea id="pem" rows="5" cols="70">%s</textarea></p>
<p><button id="verify">Verify again</button></p><pre id="out"></pre>
<script src="/trial.js"></script>"""

SCRIPT = r"""'use strict';
const bytes = text => Uint8Array.from(atob(text.replace(/-/g, '+').replace(/_/g, '/')), c => c.charCodeAt(0));
// DER ECDSA signature to the 64 bytes r and s that WebCrypto reads.
const raw = der => {
  let at = 2;
  const part = () => {
    const value = der.slice(at + 2, at += 2 + der[at + 1]);
    return [...new Uint8Array(32), ...value].slice(-32);
  };
  return new Uint8Array([...part(), ...part()]);
};
const sha256 = async data => new Uint8Array(await crypto.subtle.digest('SHA-256', data));
async function show() {
  const {response} = JSON.parse(new TextDecoder().decode(bytes(location.hash.slice(1))));
  const data = bytes(response.authenticatorData), client = bytes(response.clientDataJSON);
  const flags = {UP: 1, UV: 4, BE: 8, BS: 16, AT: 64, ED: 128};
  const clientData = JSON.parse(new TextDecoder().decode(client));
  const rpIdHash = await sha256(new TextEncoder().encode('localhost'));
  let valid = 'not checked: paste the public key';
  try {
    const der = bytes(document.getElementById('pem').value.replace(/-----[^-]+-----|\s/g, ''));
    const key = await crypto.subtle.importKey('spki', der, {name: 'ECDSA', namedCurve: 'P-256'}, false, ['verify']);
    const signed = new Uint8Array([...data, ...await sha256(client)]);
    valid = await crypto.subtle.verify({name: 'ECDSA', hash: 'SHA-256'}, key, raw(bytes(response.signature)), signed)
      ? 'VALID' : 'NOT VALID';
  } catch (error) { if (document.getElementById('pem').value.trim()) valid = `not checked: ${error.name}`; }
  document.getElementById('out').textContent = [
    `signature: ${valid}`,
    `authenticator data length: ${data.length}`,
    `flags set: ${Object.keys(flags).filter(name => data[32] & flags[name]).join(' ')}`,
    `flags clear: ${Object.keys(flags).filter(name => !(data[32] & flags[name])).join(' ')}`,
    `RP ID hash is that of localhost: ${rpIdHash.join() === data.slice(0, 32).join()}`,
    `client data names: ${Object.keys(clientData).join(' ')}`,
    `client data: ${JSON.stringify(clientData)}`,
  ].join('\n');
}
document.getElementById('verify').onclick = show;
globalThis.shown = show();
"""


def b64url(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def fragment(action: str, credential_id: str, request_id: str) -> str:
    """One synthetic request. The credential ID may be base64 or base64url."""
    request = {
        "action": action, "ct_id": 101, "reason": "Trial: no container exists", "requester": "trial-agent",
        "observed_source_ip": "192.0.2.10", "mtls_identity": "trial.example.test",
        "request_nonce": str(uuid.uuid4()), "ssh_public_key": "ssh-ed25519 synthetic-trial-value",
        "ssh_fingerprint": "SHA256:synthetic-trial-value", "self_reported_hostname": "client.example.test",
    }
    credential_id = credential_id.strip().replace("+", "-").replace("/", "_").rstrip("=")
    document = {
        "schema": "pve-approval-page-v1", "request_id": request_id, "request": request,
        "deadline": int(time.time()) + 300, "nonce": b64url(secrets.token_bytes(32)),
        "credential_ids": [credential_id],
    }
    return b64url(json.dumps(document).encode())


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args) -> None:
        pass

    def reply(self, status: int, kind: str, body: str | bytes = b"", **headers: str) -> None:
        body = body.encode() if isinstance(body, str) else body
        self.send_response(status)
        sent = {**HEADERS, **headers, "Content-Type": f"{kind}; charset=utf-8", "Content-Length": str(len(body))}
        for name, value in sent.items():
            self.send_header(name, value)
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self) -> None:
        url, port = urlsplit(self.path), self.server.server_address[1]
        query = {name: values[0] for name, values in parse_qs(url.query).items()}
        name = url.path.lstrip("/") or "index.html"
        if name == "config.js":
            config = {"broker_origin": f"http://127.0.0.1:{port}", "snapshot_retention_days": 14}
            self.reply(200, TYPES["js"], f"globalThis.APPROVAL_PAGE_CONFIG = {json.dumps(config)};\n")
        elif name in ("index.html", "page.js", "style.css"):
            self.reply(200, TYPES[name.rpartition(".")[2]], (HERE / name).read_bytes())
        elif name == "trial.js":
            self.reply(200, TYPES["js"], SCRIPT)
        elif name == "trial":
            options = "".join(f"<option>{action}</option>" for action in ACTIONS)
            # Only this trial page may submit a form. Its redirect goes to localhost, also from 127.0.0.1.
            allowed = f"form-action 'self' http://localhost:{port}"
            policy = HEADERS["Content-Security-Policy"].replace("form-action 'none'", allowed)
            self.reply(200, TYPES["html"], START % options, **{"Content-Security-Policy": policy})
        elif name == "trial/start" and query.get("action") in ACTIONS and query.get("credential_id"):
            request_id = str(uuid.uuid4())
            self.server.keys[request_id] = query.get("pem", "")
            target = fragment(query["action"], query["credential_id"], request_id)
            self.reply(303, TYPES["html"], Location=f"http://localhost:{port}/#{target}")
        elif name.startswith("v1/broker/requests/") and name.endswith("/approval"):
            pem = self.server.keys.get(name.split("/")[3], "")
            self.reply(200, TYPES["html"], RESULT % html.escape(pem))
        else:
            self.reply(404, "text/plain", "not found\n")


def server(port: int) -> ThreadingHTTPServer:
    instance = ThreadingHTTPServer(("127.0.0.1", port), Handler)
    instance.keys = {}
    return instance


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--port", type=int, default=8765)
    with server(parser.parse_args().port) as instance:
        print(f"Open http://localhost:{instance.server_address[1]}/trial  (stop with Ctrl+C)", flush=True)
        instance.serve_forever()
