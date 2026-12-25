"""The parts that the browser flows share: the real service, people with virtual passkeys and the fault detector.

Each flow is a script that you can run by hand. `.github/workflows/browser-pages.yml` runs them in CI.
All data is synthetic. Chromium comes from `playwright install chromium` or --chromium. It must create
ML-DSA passkeys. Playwright is not a dependency of the product.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import shutil
import socket
import sqlite3
import subprocess
import sys
import tempfile
import time
from collections.abc import Callable
from contextlib import closing
from pathlib import Path
from typing import NamedTuple

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
from playwright.sync_api import sync_playwright

ROOT = Path(__file__).resolve().parent.parent


class Provider(NamedTuple):
    """The request routes of a provider and the headers of its agent, as the TLS frontend sets them."""

    path: str
    agent: dict


def agent(name: str) -> dict:
    return {"X-Pve-Broker-Mtls-Identity": name, "X-Pve-Broker-Mtls-Source-Ip": "127.0.0.1"}


PVE = Provider("/v1/broker/requests", agent("agent-demo"))


def check(label: str, passed: bool, observed: str = "") -> None:
    print(f"{'PASS' if passed else 'FAIL'}  {label}" + (f"  [{observed}]" if observed else ""), flush=True)
    if not passed:
        raise SystemExit(1)


def until(condition, seconds: float = 30) -> bool:
    end = time.monotonic() + seconds
    while time.monotonic() < end:
        try:
            if condition():
                return True
        except Exception:  # the page or the service is not there yet
            pass
        time.sleep(0.1)
    return False


class Lab:
    """The broker processes, their files and the host command."""

    def __init__(self, work: Path, out: Path, browser) -> None:
        self.work, self.out, self.browser, self.people = work, out, browser, []
        self.api = browser.new_context(ignore_https_errors=True).request
        self.database, self.server = work / "broker.sqlite3", None
        with socket.socket() as probe:
            probe.bind(("127.0.0.1", 0))
            self.port = probe.getsockname()[1]
        self.origin = f"https://localhost:{self.port}"
        # For the calls that no browser makes. A search for an IPv6 address of localhost can take seconds.
        self.direct = f"https://127.0.0.1:{self.port}"
        request = "openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 1 -subj /CN=localhost"
        for command in (f"{request} -addext subjectAltName=DNS:localhost -keyout tls.key -out tls.crt",
                        "openssl genpkey -algorithm ed25519 -out lease.pem"):
            subprocess.run(command.split(), cwd=work, check=True, capture_output=True)
        (work / "lease.pem").chmod(0o600)
        self.env = {
            "PATH": os.environ["PATH"], "PVE_BROKER_DATABASE": str(self.database),
            "PVE_BROKER_LEASE_KEY_PATH": str(work / "lease.pem"), "PVE_BROKER_RP_ID": "localhost",
            "PVE_BROKER_ORIGIN": self.origin, "PVE_BROKER_ENROLLMENT_KEY": "synthetic-enrollment-key",
            "PVE_BROKER_POLICY_FILE": str(ROOT / "examples/pve-policy.json"),
            "PVE_BROKER_MTLS_CLIENTS_JSON": '{"agent-demo": "127.0.0.1"}',
        }

    def start(self, release: Path, **settings: str) -> bool:
        """Start the service of *release*; return False if it stops before it serves."""
        python = sys.executable if release == ROOT else release / ".venv/bin/python"
        command = [python, "-m", "uvicorn", "privilege_broker.pve.service:create_broker_app_from_env", "--factory",
                   "--port", str(self.port), "--no-proxy-headers", "--timeout-graceful-shutdown", "3",
                   "--ssl-keyfile", self.work / "tls.key", "--ssl-certfile", self.work / "tls.crt"]
        with (self.work / "server.log").open("a") as log:
            self.server = subprocess.Popen(command, cwd=release, env=self.env | settings, stdout=log, stderr=log)
        ready = until(lambda: self.server.poll() is not None or self.api.get(self.direct + "/health").ok)
        check(f"the service of {release.name} serves or stops", ready)
        return self.server.poll() is None

    def stop(self) -> None:
        if self.server and self.server.poll() is None:
            self.server.terminate()
            try:
                self.server.wait(30)
            except subprocess.TimeoutExpired:
                self.server.kill()
                raise

    def post(self, path: str, body: dict, headers: dict):
        """Send *body* as a client that is not a browser."""
        headers = headers | {"Content-Type": "application/json"}
        return self.api.post(self.direct + path, data=json.dumps(body), headers=headers)

    def enrollment(self, operator: str) -> str:
        """Start the first enrollment and return the path of its page."""
        key = {"X-Broker-Enrollment-Key": self.env["PVE_BROKER_ENROLLMENT_KEY"]}
        reply = self.post("/v1/broker/enrollments", {"operator": operator}, key)
        check("the enrollment starts", reply.ok, "" if reply.ok else reply.text())
        return f"/v1/broker/enroll/{reply.json()['enrollment_id']}"

    def admin(self, *arguments: str, status: int = 0) -> str:
        command = [sys.executable, "-m", "privilege_broker.pve.admin_command", *arguments]
        done = subprocess.run(command, cwd=ROOT, env=self.env, capture_output=True, text=True)
        label = f"privilege-broker-admin {' '.join(arguments[:2])} exits {status}"
        check(label, done.returncode == status, "" if done.returncode == status else done.stderr.strip())
        return done.stdout

    def schema(self) -> int:
        with closing(sqlite3.connect(self.database)) as database:
            return database.execute("PRAGMA user_version").fetchone()[0]


class Person:
    """One browser profile with one authenticator plugged in at a time.

    It records each fault of each page that it opens. *expected* is a pattern for the console
    errors that the flow causes on purpose; it cannot hide a script error or a policy violation.
    """

    def __init__(self, lab: Lab, who: str, expected: str = "(?!)", headers: dict | None = None) -> None:
        self.lab, self.who, self.expected, self.keys, self.plugged, self.faults = lab, who, expected, {}, None, []
        context = lab.browser.new_context(ignore_https_errors=True, extra_http_headers=headers)
        context.grant_permissions(["clipboard-read", "clipboard-write"], origin=lab.origin)
        context.on("weberror", lambda fault: self.faults.append(f"script error: {fault.error}"))
        context.on("console", self.listen)
        self.page = context.new_page()
        lab.people.append(self)
        self.cdp = context.new_cdp_session(self.page)
        self.cdp.send("WebAuthn.enable")

    def listen(self, line) -> None:
        if "Content Security Policy" in line.text:
            self.faults.append(f"policy violation: {line.text}")
        elif line.type == "error" and not re.match(self.expected, line.text):
            self.faults.append(f"console error: {line.text}")

    def healthy(self, step: str) -> None:
        """Fail if a page of this person had a fault since the start."""
        self.page.wait_for_timeout(100)  # the last events must arrive
        check(f"no page of {self.who} has a fault: {step}", not self.faults, "; ".join(self.faults))

    def key(self, label: str) -> None:
        """Unplug the present authenticator and plug in *label*, with the passkeys that it has."""
        if self.plugged:
            ident, old = self.plugged
            self.keys[old] = self.cdp.send("WebAuthn.getCredentials", {"authenticatorId": ident})["credentials"]
            self.cdp.send("WebAuthn.removeVirtualAuthenticator", {"authenticatorId": ident})
        options = {"protocol": "ctap2", "transport": "internal", "hasResidentKey": True,
                   "hasUserVerification": True, "isUserVerified": True}
        ident = self.cdp.send("WebAuthn.addVirtualAuthenticator", {"options": options})["authenticatorId"]
        for credential in self.keys.get(label, []):
            self.cdp.send("WebAuthn.addCredential", {"authenticatorId": ident, "credential": credential})
        self.plugged = ident, label

    def says(self, text: str, selector: str = "#state") -> None:
        shown = until(lambda: text in self.page.inner_text(selector), 15)
        check(f"{self.who} sees: {text}", shown, "" if shown else self.page.inner_text(selector)[:300])

    def press(self, name: str, expected: str, selector: str = "#state") -> None:
        self.page.get_by_role("button", name=name, exact=True).click()
        self.says(expected, selector)

    def open(self, path: str) -> int:
        return self.page.goto(path if "://" in path else self.lab.origin + path).status

    def sign_in(self, works: bool = True) -> None:
        self.page.context.clear_cookies()
        self.open("/")
        self.page.click("#signin-btn")
        if works:
            check(f"{self.who} signs in with {self.plugged[1]}", until(lambda: self.page.is_visible("#console-view")))
        else:
            self.says("Passkey sign-in was not completed.", "#signin-msg")

    def request(self, action: str = "ct.start") -> str:
        """Let the synthetic agent make a PVE request and open its approval page."""
        key = Ed25519PrivateKey.generate().public_key().public_bytes(Encoding.OpenSSH, PublicFormat.OpenSSH).decode()
        return self.propose(PVE, {
            "action": action, "ct_id": 7001, "reason": "trial", "requester": "demo", "ssh_public_key": key})

    def propose(self, provider: Provider, body: dict) -> str:
        reply = self.lab.post(provider.path, body, provider.agent)
        check("the agent creates a request", reply.status == 201, "" if reply.ok else reply.text())
        self.open(f"{provider.path}/{reply.json()['request_id']}/approval")
        return reply.json()["request_id"]

    def decide(self, request_id: str, works: bool = True, provider: Provider = PVE, deny: bool = False) -> None:
        self.page.click("#deny" if deny else "#approve")
        self.says("Denied. No action will run." if deny else
                  "Approval recorded" if works else "passkey confirmation was not completed")
        reply = self.lab.api.get(f"{self.lab.direct}{provider.path}/{request_id}", headers=provider.agent)
        expected = "denied" if deny else "approved" if works else "pending"
        check(f"the agent reads the request as {expected}", reply.json()["status"] == expected)

    def shot(self, name: str) -> None:
        self.page.screenshot(path=self.lab.out / f"{name}.png", full_page=True)


def run(parser: argparse.ArgumentParser, flow: Callable[[Lab, argparse.Namespace], None]) -> None:
    """Run *flow* with a new lab. Keep the screenshots and the service log, and stop each process."""
    parser.add_argument("--chromium", help="path of a Chromium instead of the one of playwright")
    parser.add_argument("--out", type=Path, help="directory for the screenshots and the service log")
    arguments = parser.parse_args()
    out = (arguments.out or Path(tempfile.mkdtemp(prefix="broker-flow-out-"))).resolve()
    out.mkdir(parents=True, exist_ok=True)
    start = time.monotonic()
    with tempfile.TemporaryDirectory(prefix="broker-flow-") as work, sync_playwright() as playwright:
        browser = playwright.chromium.launch(executable_path=arguments.chromium, args=["--ignore-certificate-errors"])
        lab = Lab(Path(work), out, browser)
        print(f"Chromium {browser.version}; screenshots and service log in {out}")
        try:
            flow(lab, arguments)
            for person in lab.people:
                person.healthy("the complete flow")
            print(f"the complete flow passed in {time.monotonic() - start:.0f} s")
        except BaseException:
            for person in lab.people:
                print(f"faults of the pages of {person.who}: {person.faults}", flush=True)
                person.shot(f"failure-{person.who}")
            raise
        finally:
            lab.stop()
            shutil.copy(lab.work / "server.log", out / "server.log")
            browser.close()
