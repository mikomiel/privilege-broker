"""Prototype of the approval page: the same bytes as the broker, each refusal, one way out and the headers."""

from __future__ import annotations

import ast
import importlib.util
import json
import os
import re
import shutil
import subprocess
import sys
import threading
from http.client import HTTPConnection
from pathlib import Path
from urllib.parse import urlencode

import pytest
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
from test_pve_webauthn import SoftwareAuthenticator

from privilege_broker.core.canonical import b64decode, b64encode, canonical_json
from privilege_broker.core.ceremony import Ceremony, Purpose
from privilege_broker.core.text import visible_text
from privilege_broker.pve.authorization import CanonicalRequest

PAGE = Path(__file__).parent / "approval_page_prototype"
VECTORS = json.loads((Path(__file__).parent / "vectors" / "pve-approval-challenge-v1.json").read_text("utf-8"))
ORIGIN, HOST = "https://broker.example.test", "approve.example.test"
SCRIPTS = (PAGE / "config.js").read_text("utf-8") + (PAGE / "page.js").read_text("utf-8")
_spec = importlib.util.spec_from_file_location("approval_trial_server", PAGE / "serve.py")
serve = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(serve)

# CI always runs these tests: a runner without Node.js must fail there.
needs_node = pytest.mark.skipif(
    shutil.which("node") is None and not os.environ.get("CI"), reason="Node.js is not installed"
)
_HARNESS = """
const input = JSON.parse(require('fs').readFileSync(0, 'utf8'));
const bytes = text => new Uint8Array(Buffer.from(text, 'base64url'));
const text = node => [node.textContent, ...node.children.map(text)].filter(Boolean).join('\\n');
async function run(item) {
  const log = {};
  const node = hidden => ({hidden, textContent: '', value: '', children: [],
    append(...nodes) { this.children.push(...nodes); }});
  const elements = Object.fromEntries(Object.entries(item.ids).map(([id, hidden]) => [id, node(hidden)]));
  Object.entries(item.values || {}).forEach(([id, value]) => { elements[id].value = value; });
  const document = {createElement: () => node(false), getElementById: id => {
    if (!elements[id]) throw new Error(`no element ${id}`);
    return elements[id];
  }};
  const location = {hostname: input.host, hash: item.hash, assign: url => { log.url = url; },
    reload: () => { log.reloaded = true; }};
  // A new fragment on the open page: the harness reports it at once.
  globalThis.addEventListener = (name, handler) => { if (name === 'hashchange') handler(); };
  const navigator = {credentials: {
    get: async ({publicKey}) => {
      log.get = {...publicKey, challenge: Buffer.from(publicKey.challenge).toString('base64url'),
        allowCredentials: publicKey.allowCredentials.map(key => Buffer.from(key.id).toString('base64url'))};
      const response = Object.fromEntries(Object.entries(item.assertion).map(([k, v]) => [k, bytes(v)]));
      return {rawId: bytes(item.id), response};
    },
    create: async ({publicKey}) => {
      log.create = publicKey;
      const data = new Uint8Array(37);
      data[32] = item.flags;
      return {rawId: bytes('-_8'), response: {getAuthenticatorData: () => data.buffer,
        getPublicKeyAlgorithm: () => item.algorithm, getPublicKey: () => bytes(item.spki).buffer}};
    },
  }};
  Date.now = () => item.now * 1000;
  new Function('document', 'navigator', 'location', item.script)(document, navigator, location);
  await globalThis.shown;
  Date.now = () => (item.now + (item.later || 0)) * 1000;
  if (item.click) await elements[item.click].onclick();
  log.text = Object.fromEntries(Object.entries(elements).map(([id, element]) => [id, text(element)]));
  log.shown = Object.keys(elements).filter(id => !elements[id].hidden);
  if (item.request) log.canonical = globalThis.ApprovalPage.canonicalJson(item.request);
  if (item.visible) log.visible = globalThis.ApprovalPage.visible(item.visible);
  log.written = (item.unwritable || []).filter(value => {
    try { globalThis.ApprovalPage.canonicalJson(value); return true; } catch { return false; }
  });
  return log;
}
(async () => {
  const results = [];
  for (const item of input.runs) results.push(await run(item));
  console.log(JSON.stringify(results));
})();
"""


def _node(*runs: dict) -> list[dict]:
    html = (PAGE / "index.html").read_text("utf-8")
    ids = {name: bool(hidden) for name, hidden in re.findall(r'id="([\w-]+)"( hidden)?', html)}
    runs = [{"ids": ids, "script": SCRIPTS, "hash": "", "now": 0, **run} for run in runs]
    data = json.dumps({"host": HOST, "runs": runs})
    result = subprocess.run(["node", "-e", _HARNESS], input=data, capture_output=True, text=True, timeout=60)
    assert result.returncode == 0, result.stderr
    return json.loads(result.stdout)


def _document(vector: dict) -> dict:
    names = ("request_id", "request", "deadline", "nonce")
    return {"schema": "pve-approval-page-v1", **{name: vector[name] for name in names}, "credential_ids": ["AQID"]}


def _hash(document: object) -> str:
    return "#" + b64encode(json.dumps(document).encode())


def _changed(path: str, *value: object) -> dict:
    """The first vector with one member set, or removed without a value."""
    document = json.loads(json.dumps(_document(VECTORS["vectors"][0])))
    *parents, name = path.split(".")
    target = document
    for parent in parents:
        target = target[parent]
    if value:
        target[name] = value[0]
    else:
        del target[name]
    return document


@pytest.mark.parametrize("vector", VECTORS["vectors"], ids=lambda vector: vector["name"])
def test_vectors_match_the_broker(vector):
    request = CanonicalRequest(**vector["request"])
    ceremony = Ceremony(Purpose.PVE_APPROVAL, vector["request_id"], b64decode(vector["nonce"]), vector["deadline"])
    assert request.canonical() == canonical_json(vector["request"]) == vector["canonical"]
    assert request.digest() == vector["digest"]
    assert b64encode(ceremony.challenge(request.digest())) == vector["challenge"]


@needs_node
def test_page_signs_the_vectors_and_returns_only_to_the_broker():
    assertion = {name: b64encode(name.encode()) for name in ("authenticatorData", "clientDataJSON", "signature")}
    runs = [
        {"hash": _hash(_document(vector)), "now": vector["deadline"] - 100, "request": vector["request"],
         "click": "approve", "assertion": assertion, "id": "AQID"}
        for vector in VECTORS["vectors"]
    ]
    for vector, result in zip(VECTORS["vectors"], _node(*runs), strict=True):
        assert result["canonical"].encode() == vector["canonical"].encode()
        assert result["get"] == {
            "challenge": vector["challenge"], "rpId": HOST, "userVerification": "required",
            "allowCredentials": ["AQID"],
        }
        target, _, returned = result["url"].partition("#")
        assert target == f"{ORIGIN}/v1/broker/requests/{vector['request_id']}/approval"
        assert json.loads(b64decode(returned)) == {
            "id": "AQID", "rawId": "AQID", "type": "public-key", "response": assertion,
        }
        request, text = vector["request"], result["text"]
        assert (text["action"], text["container"]) == (request["action"], str(request["ct_id"]))
        for element, name in (("requester", "requester"), ("reason", "reason"), ("source", "observed_source_ip")):
            assert text[element] == visible_text(request[name])
        assert visible_text(request["ssh_fingerprint"]) in text["details"]
    assert "older than 14 days" in _node(runs[1])[0]["text"]["effect"]


@needs_node
def test_page_refuses():
    deadline = VECTORS["vectors"][0]["deadline"]
    now = deadline - 100
    cases = {name: _hash(_changed(*change)) for name, *change in VECTORS["refused"]}
    for name, limit in VECTORS["limits"].items():
        # The limit counts code points, so each of these characters counts once.
        cases[f"long {name}"] = _hash(_changed(f"request.{name}", "\U0001d11e" * (limit + 1)))
    text = json.dumps(_document(VECTORS["vectors"][0])).encode()
    cases |= {"not base64url": "#!", "not UTF-8": "#" + b64encode(text.replace(b"Start", b"\xff")),
              "not JSON": "#" + b64encode(b"APPROVE now"), "list": _hash([])}
    runs = [{"hash": value, "now": now} for value in cases.values()]
    good = _hash(_document(VECTORS["vectors"][0]))
    runs += [{"hash": good, "now": deadline + 1}, {"hash": good, "now": deadline - 331}]
    for name, result in zip([*cases, "past", "far"], _node(*runs), strict=True):
        # "Refused:" is a check of the page, not an accident such as a TypeError.
        assert "approval" not in result["shown"] and result["text"]["status"].startswith("Refused: "), name
        assert "APPROVE" not in result["text"]["status"], name
    edges = [{"hash": good, "now": deadline}, {"hash": good, "now": deadline - 330}]
    edges += [
        {"hash": _hash(_changed(f"request.{name}", "\U0001d11e" * limit)), "now": now}
        for name, limit in VECTORS["limits"].items()
    ]
    assert all("approval" in result["shown"] for result in _node(*edges))
    [late] = _node({"hash": good, "now": now, "later": 101, "click": "approve"})
    assert "get" not in late and "url" not in late and "past" in late["text"]["status"]


@needs_node
def test_page_writes_and_shows_like_the_broker():
    unwritable = [{"a": value} for value in ("\ud800", 1.5, 2**53, True, None, [])]
    hidden = ("a \u00e9 \u27e6\u27e7\x00\xad\xa0\u034f\u115f\u1160\u17b4\u17b5\u180b\u180f\u2028\u2029\u2800"
              "\u3164\ue000\ufe00\ufe0f\uffa0\ud800\U000e0000\U000e0100\U000e01ef\U0010ffff")
    [result] = _node({"unwritable": unwritable, "visible": hidden})
    assert result["written"] == [] and result["visible"] == visible_text(hidden)


@needs_node
def test_page_takes_its_two_values_from_the_configuration():
    vector = VECTORS["vectors"][1]

    def run(origin, days):
        config = {"broker_origin": origin, "snapshot_retention_days": days}
        return {"script": f"globalThis.APPROVAL_PAGE_CONFIG = {json.dumps(config)};\n"
                + (PAGE / "page.js").read_text("utf-8"), "hash": _hash(_document(vector)),
                "now": vector["deadline"], "id": "AQID",
                "assertion": {"authenticatorData": "AA", "clientDataJSON": "AA", "signature": "AA"}}

    other, *refused = _node(
        run("https://other.example.test", 3) | {"click": "approve"},
        run(f"{ORIGIN}/", 14), run(ORIGIN, 0), run(ORIGIN, "14"),
    )
    assert other["url"].startswith("https://other.example.test/v1/") and "than 3 days" in other["text"]["effect"]
    assert other["reloaded"]
    assert all("approval" not in result["shown"] and "configuration" in result["text"]["status"] for result in refused)


@needs_node
def test_new_key():
    public = SoftwareAuthenticator().key.public_key()
    spki = b64encode(public.public_bytes(Encoding.DER, PublicFormat.SubjectPublicKeyInfo))
    key = {"click": "make", "spki": spki, "algorithm": -7}
    made, copied, rsa = _node(
        key | {"flags": 0x45}, key | {"flags": 0x4D}, key | {"flags": 0x45, "algorithm": -257}
    )
    assert not rsa["text"]["pem"] and "ES256" in rsa["text"]["status"]
    selection = made["create"]["authenticatorSelection"]
    assert made["create"]["rp"]["id"] == HOST and made["create"]["pubKeyCredParams"] == [
        {"type": "public-key", "alg": -7}
    ]
    assert selection == {
        "authenticatorAttachment": "cross-platform", "userVerification": "required",
        "residentKey": "discouraged", "requireResidentKey": False,
    }
    assert (made["text"]["id-base64"], made["text"]["id-base64url"]) == ("+/8=", "-_8")
    # _node joins text without a change, so this is the exact PEM file that openssl and fido2-assert read.
    assert made["text"]["pem"] == public.public_bytes(Encoding.PEM, PublicFormat.SubjectPublicKeyInfo).decode()
    assert not copied["text"]["pem"] and "BE" in copied["text"]["status"]


@needs_node
def test_trial_result_reads_an_assertion():
    key = SoftwareAuthenticator()
    credential = key.credential(b64encode(b"x" * 32), rp_id="localhost")
    public = key.key.public_key().public_bytes(Encoding.PEM, PublicFormat.SubjectPublicKeyInfo).decode()
    other = SoftwareAuthenticator().key.public_key()
    other = other.public_bytes(Encoding.PEM, PublicFormat.SubjectPublicKeyInfo).decode()
    run = {"script": serve.SCRIPT, "ids": {"pem": False, "verify": False, "out": False},
           "hash": "#" + b64encode(json.dumps(credential).encode())}
    right, wrong = _node(run | {"values": {"pem": public}}, run | {"values": {"pem": other}})
    assert "RP ID hash is that of localhost: true" in right["text"]["out"]
    flags = {0x08: "BE", 0x10: "BS", 0x40: "AT", 0x80: "ED"}
    variants = []
    for bit in flags:
        reply = key.credential(b64encode(b"x" * 32))  # the RP ID of the broker tests, not localhost
        data = bytearray(b64decode(reply["response"]["authenticatorData"]))
        data[32] = bit
        reply["response"]["authenticatorData"] = b64encode(bytes(data))
        variants.append(run | {"hash": "#" + b64encode(json.dumps(reply).encode())})
    for name, result in zip(flags.values(), _node(*variants), strict=True):
        assert f"flags set: {name}\n" in result["text"]["out"]
        assert "RP ID hash is that of localhost: false" in result["text"]["out"]
    assert "signature: VALID" in right["text"]["out"] and "signature: NOT VALID" in wrong["text"]["out"]
    assert "length: 37\nflags set: UP UV\nflags clear: BE BS AT ED" in right["text"]["out"]
    assert "client data names: type challenge origin crossOrigin" in right["text"]["out"]


def test_page_has_no_network_storage_or_markup_function():
    script = (PAGE / "page.js").read_text("utf-8")
    forbidden = (
        r"\b(fetch|XMLHttpRequest|WebSocket|EventSource|sendBeacon|localStorage|sessionStorage|indexedDB|cookie"
        r"|eval|Function|innerHTML|outerHTML|insertAdjacentHTML|serviceWorker|caches|postMessage|import|href)\b"
    )
    assert not re.findall(forbidden, script)
    assert script.count("location.assign(") == 1
    html = (PAGE / "index.html").read_text("utf-8")
    assert "://" not in html + (PAGE / "style.css").read_text("utf-8")
    assert "<h2>Claims of the broker - not verified</h2>" in html


def test_trial_server_headers_and_round_trip():
    tree = ast.parse((PAGE / "serve.py").read_text("utf-8"))
    imports = {alias.name for node in ast.walk(tree) if isinstance(node, ast.Import) for alias in node.names}
    imports |= {node.module for node in ast.walk(tree) if isinstance(node, ast.ImportFrom)}
    assert {name.partition(".")[0] for name in imports} <= sys.stdlib_module_names
    # Design section 1, written again here: a comparison with serve.HEADERS would accept each value.
    headers = {
        "Content-Security-Policy": "default-src 'none'; script-src 'self'; style-src 'self'; base-uri 'none'; "
        "form-action 'none'; frame-ancestors 'none'",
        "Cross-Origin-Opener-Policy": "same-origin", "Referrer-Policy": "no-referrer",
        "X-Content-Type-Options": "nosniff", "Cache-Control": "no-store",
        "Strict-Transport-Security": "max-age=31536000",
        "Permissions-Policy": "publickey-credentials-create=(self), publickey-credentials-get=(self)",
    }
    with serve.server(0) as server:
        host, port = server.server_address
        assert host == "127.0.0.1"
        threading.Thread(target=server.serve_forever, daemon=True).start()

        def get(path):
            connection = HTTPConnection(host, port, timeout=10)
            connection.request("GET", path)
            reply = connection.getresponse()
            body = reply.read().decode()
            connection.close()
            return reply, body

        try:
            for path, status in (("/", 200), ("/page.js", 200), ("/style.css", 200), ("/config.js", 200),
                                 ("/.well-known/webauthn", 404), ("/serve.py", 404)):
                reply, _ = get(path)
                assert reply.status == status, path
                assert {name: reply.headers[name] for name in headers} == headers, path
            assert f'"http://127.0.0.1:{port}"' in get("/config.js")[1]
            query = urlencode({"action": "ct.stop", "credential_id": "+/8=", "pem": "<pem>"})
            location = get(f"/trial/start?{query}")[0].headers["Location"]
            assert location.startswith(f"http://localhost:{port}/#")
            document = json.loads(b64decode(location.partition("#")[2]))
            assert document["credential_ids"] == ["-_8"] and document["request"]["action"] == "ct.stop"
            assert "&lt;pem&gt;" in get(f"/v1/broker/requests/{document['request_id']}/approval")[1]
        finally:
            server.shutdown()
