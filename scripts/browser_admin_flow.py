#!/usr/bin/env python3
"""Run the passkey management flow in Chromium with virtual authenticators and synthetic data.

Run it by hand; CI does not. Export the earlier releases into new, empty directories:

    git archive v0.9.0 | tar -x -C PREVIOUS && uv sync --frozen --project PREVIOUS
    git archive v0.7.0 | tar -x -C OLDER && uv sync --frozen --project OLDER
    uv run --with playwright==1.66.1 python scripts/browser_admin_flow.py --previous PREVIOUS --older OLDER

PREVIOUS is an earlier release with another schema. OLDER ignores the schema number (0.7.0 or earlier).
Chromium comes from `playwright install chromium` or --chromium. It must create ML-DSA passkeys.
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
from contextlib import closing
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
from playwright.sync_api import sync_playwright

ROOT = Path(__file__).resolve().parent.parent
AGENT = {"X-Pve-Broker-Mtls-Identity": "agent-demo", "X-Pve-Broker-Mtls-Source-Ip": "127.0.0.1"}
# On demand, an authenticator that knows only ES256, as for a passkey of an old release.
ONLY_ES256 = """const create = navigator.credentials.create.bind(navigator.credentials);
navigator.credentials.create = options => {
  if (sessionStorage.es256) options.publicKey.pubKeyCredParams = [{type: 'public-key', alg: -7}];
  return create(options);
};"""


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

    def __init__(self, work: Path, api) -> None:
        self.work, self.api, self.database, self.server = work, api, work / "broker.sqlite3", None
        with socket.socket() as probe:
            probe.bind(("127.0.0.1", 0))
            self.port = probe.getsockname()[1]
        self.origin = f"https://localhost:{self.port}"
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
        ready = until(lambda: self.server.poll() is not None or self.api.get(self.origin + "/health").ok)
        check(f"the service of {release.name} serves or stops", ready)
        return self.server.poll() is None

    def stop(self) -> None:
        if self.server and self.server.poll() is None:
            self.server.terminate()
            self.server.wait(60)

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
    """One browser profile with one authenticator plugged in at a time."""

    def __init__(self, lab: Lab, browser, who: str) -> None:
        self.lab, self.who, self.keys, self.plugged = lab, who, {}, None
        context = browser.new_context(ignore_https_errors=True)
        context.grant_permissions(["clipboard-read", "clipboard-write"], origin=lab.origin)
        context.add_init_script(ONLY_ES256)
        self.page, self.blocked = context.new_page(), []
        self.page.on("console", lambda line: "Content Security Policy" in line.text and self.blocked.append(line.text))
        self.cdp = context.new_cdp_session(self.page)
        self.cdp.send("WebAuthn.enable")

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

    def fill(self, value: str, expected: str = "Read the change") -> None:
        self.page.fill("#new-name", value)
        self.press("Continue", expected)

    def confirm(self, expected: str = "The change is applied") -> None:
        self.press("Confirm with passkey", expected)

    def open(self, path: str) -> int:
        return self.page.goto(path if "://" in path else self.lab.origin + path).status

    def security(self) -> None:
        self.open("/security")
        check(f"{self.who} opens /security", until(lambda: self.page.is_visible("#lists")))

    def sign_in(self, works: bool = True) -> None:
        self.page.context.clear_cookies()
        self.open("/")
        self.page.click("#signin-btn")
        if works:
            check(f"{self.who} signs in with {self.plugged[1]}", until(lambda: self.page.is_visible("#console-view")))
        else:
            self.says("Passkey sign-in was not completed.", "#signin-msg")

    def request(self) -> str:
        """Let the synthetic agent make a request and open its approval page."""
        key = Ed25519PrivateKey.generate().public_key().public_bytes(Encoding.OpenSSH, PublicFormat.OpenSSH).decode()
        body = {"action": "ct.start", "ct_id": 7001, "reason": "trial", "requester": "demo", "ssh_public_key": key}
        reply = self.lab.api.post(self.lab.origin + "/v1/broker/requests", data=json.dumps(body),
                                  headers=AGENT | {"Content-Type": "application/json"})
        check("the agent creates a request", reply.status == 201, "" if reply.ok else reply.text())
        self.open(f"/v1/broker/requests/{reply.json()['request_id']}/approval")
        return reply.json()["request_id"]

    def decide(self, request_id: str, works: bool = True) -> None:
        self.page.click("#approve")
        self.says("Approval recorded" if works else "passkey confirmation was not completed")
        reply = self.lab.api.get(f"{self.lab.origin}/v1/broker/requests/{request_id}", headers=AGENT)
        expected = "approved" if works else "pending"
        check(f"the agent reads the request as {expected}", reply.json()["status"] == expected)

    def register(self, link: str, label: str) -> str:
        """Register a new passkey with a link and return the comparison code."""
        self.key(label)
        self.open(link)
        self.press("Register passkey", "Passkey registered")
        code = self.page.inner_text("#code")
        check(f"{self.who} sees the code in groups", bool(re.fullmatch(r"(\w{4}-){2}\w{4}", code)))
        return code

    def shot(self, out: Path, name: str) -> None:
        self.page.screenshot(path=out / f"{name}.png", full_page=True)


def flow(lab: Lab, a: Person, b: Person, previous: Path, older: Path, out: Path) -> None:
    print(f"--- upgrade from {previous.name}")
    check("the previous release serves", lab.start(previous, PVE_BROKER_ENROLLMENT_ENABLED="true"))
    reply = lab.api.post(lab.origin + "/v1/broker/enrollments", data=json.dumps({"operator": "Admin A"}), headers={
        "Content-Type": "application/json", "X-Broker-Enrollment-Key": lab.env["PVE_BROKER_ENROLLMENT_KEY"]})
    a.key("A-old")
    a.open(f"/v1/broker/enroll/{reply.json()['enrollment_id']}")
    a.page.evaluate("sessionStorage.es256 = '1'")
    a.press("Enroll passkey", "Passkey enrolled")
    a.page.evaluate("sessionStorage.clear()")
    a.sign_in()
    a.decide(a.request())
    lab.stop()
    backup, old_schema = lab.work / "backup.sqlite3", lab.schema()
    with closing(sqlite3.connect(lab.database)) as source, closing(sqlite3.connect(backup)) as target:
        source.backup(target)
    check("the new release serves with the feature off", lab.start(ROOT))
    check("/security does not exist", a.open("/security") == 404)
    a.sign_in()
    a.decide(a.request())
    lab.stop()

    print("--- second passkey")
    lab.start(ROOT, PVE_BROKER_ADMIN_MANAGEMENT_ENABLED="true")
    a.sign_in()
    a.security()
    a.says("Replacement recommended", "#passkeys")
    a.press("Add a passkey", "This authenticator already has a passkey")
    a.key("A-new")
    a.press("Add a passkey", "has no authority yet")
    a.key("A-old")
    a.fill("Second key")
    a.says("ML-DSA-87", "#confirm-details")
    a.confirm()
    a.says("Second key", "#passkeys")
    a.shot(out, "second-passkey")
    a.key("A-new")
    a.sign_in()
    a.decide(a.request())

    print("--- invitation")
    a.security()
    a.page.click("#invite")
    a.fill("Admin B")
    a.confirm("The invitation is open")
    link = a.page.inner_text("#link-text")
    a.press("Copy the link", "Copied", "#link-note")
    check("the clipboard has the link", a.page.evaluate("navigator.clipboard.readText()") == link)
    a.press("I have the link", "Admin B", "#invitations")
    code = b.register(link, "B-key")
    b.shot(out, "comparison-code")
    b.page.goto("about:blank")  # a new fragment alone does not load the page again
    b.open(link)
    b.press("Register passkey", "This link cannot be used")
    # A headless browser does not hide a page, so the event is sent by the script.
    a.page.evaluate("document.dispatchEvent(new Event('visibilitychange'))")
    a.page.get_by_role("button", name="Confirm: Admin B", exact=True).click()
    a.fill("0000-0000-0000", "comparison code does not match")
    a.fill(code)
    a.confirm()
    a.says("Admin B", "#admins")
    b.sign_in()
    b.decide(b.request())

    print("--- removal of an admin")
    pending = b.request()
    a.security()
    a.press("Remove: Admin B", "Read the change")
    a.says("Passkeys that end", "#confirm-details")
    a.shot(out, "removal")
    a.confirm()
    b.decide(pending, works=False)
    b.sign_in(works=False)
    a.press("Remove: Admin A", "the last admin with a passkey cannot be removed")

    print("--- recovery with the host command")
    for reference in re.findall(r"^Passkey: (\w+)", lab.admin("list"), re.MULTILINE):
        lab.admin("revoke", reference, "--last")
    lab.admin("sign-out", "--all")
    a.open("/")
    a.says("No passkey is active", "#signin-msg")
    code = a.register(re.search(r"Link: (\S+)", lab.admin("recover", "start", "--admin", "Admin A"))[1], "A-recovery")
    lab.admin("recover", "finish", "--code", "000000000000", status=1)
    lab.admin("recover", "finish", "--code", code)
    a.sign_in()
    a.decide(a.request())
    a.security()
    a.says("admin.recover", "#changes")
    a.shot(out, "after-recovery")
    lab.stop()

    print("--- rollback on the same database")
    lab.start(ROOT)
    a.sign_in()
    a.decide(a.request())
    lab.stop()
    check("the previous release refuses the newer schema", not lab.start(previous))
    check(f"{older.name} serves the same database", lab.start(older))
    a.sign_in()
    a.decide(a.request())
    a.key("A-new")  # revoked before the recovery
    a.sign_in(works=False)
    b.sign_in(works=False)
    a.key("A-recovery")
    a.sign_in()
    lab.stop()
    lab.start(ROOT)
    a.open("/")
    check("a session of the older release is not valid after the upgrade", a.page.is_visible("#signin-view"))
    lab.stop()

    print("--- rollback to the backup from before the upgrade")
    for suffix in ("", "-wal", "-shm"):
        Path(f"{lab.database}{suffix}").unlink(missing_ok=True)
    shutil.copy(backup, lab.database)
    lab.database.chmod(0o600)
    lab.admin("sign-out", "--all")
    check("the host command does not migrate the backup", lab.schema() == old_schema)
    check("the previous release serves the backup", lab.start(previous))
    a.sign_in(works=False)  # the passkey that the recovery added after the backup
    a.key("A-old")
    a.sign_in()
    a.decide(a.request())
    lab.stop()
    lab.admin("revoke", re.search(r"^Passkey: (\w+)", lab.admin("list"), re.MULTILINE)[1], "--last")
    check("list and revoke do not migrate the backup", lab.schema() == old_schema)
    check("the previous release serves after the revoke", lab.start(previous))
    a.page.context.clear_cookies()
    a.open("/")
    a.says("No passkey is", "#signin-msg")


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--previous", type=Path, required=True, help="installed export of an earlier release")
    parser.add_argument("--older", type=Path, required=True, help="installed export of 0.7.0 or earlier")
    parser.add_argument("--chromium", help="path of a Chromium instead of the one of playwright")
    parser.add_argument("--out", type=Path, help="directory for the screenshots and the service log")
    arguments = parser.parse_args()
    out = (arguments.out or Path(tempfile.mkdtemp(prefix="broker-flow-out-"))).resolve()
    out.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix="broker-flow-") as work, sync_playwright() as playwright:
        browser = playwright.chromium.launch(executable_path=arguments.chromium, args=["--ignore-certificate-errors"])
        lab = Lab(Path(work), browser.new_context(ignore_https_errors=True).request)
        print(f"Chromium {browser.version}; screenshots and service log in {out}")
        a, b = Person(lab, browser, "A"), Person(lab, browser, "B")
        try:
            flow(lab, a, b, arguments.previous.resolve(), arguments.older.resolve(), out)
            blocked = "; ".join(a.blocked + b.blocked)
            check("no page breaks its content security policy", not blocked, blocked)
            print("the complete flow passed")
        except BaseException:
            a.shot(out, "failure-a")
            b.shot(out, "failure-b")
            raise
        finally:
            lab.stop()
            shutil.copy(lab.work / "server.log", out / "server.log")
            browser.close()


if __name__ == "__main__":
    main()
