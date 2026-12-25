#!/usr/bin/env python3
"""Run the passkey management flow in Chromium with virtual authenticators and synthetic data.

CI runs it for a change of the pages. To run it by hand, export the earlier releases into new, empty directories:

    git archive v0.9.0 | tar -x -C PREVIOUS && uv sync --frozen --project PREVIOUS
    git archive v0.7.0 | tar -x -C OLDER && uv sync --frozen --project OLDER
    uv run --with playwright==1.66.1 python scripts/browser_admin_flow.py --previous PREVIOUS --older OLDER

PREVIOUS is an earlier release with another schema. OLDER ignores the schema number (0.7.0 or earlier).
"""

from __future__ import annotations

import argparse
import re
import shutil
import sqlite3
from contextlib import closing
from pathlib import Path

from browser_lab import ROOT, Lab, Person, check, run, until

# The flow sends requests that the service refuses, and stops the service while a page reads its state.
REFUSED = r"Failed to load resource: (the server responded with a status of 4\d\d |net::ERR_CONNECTION_REFUSED$)"
# On demand, an authenticator that knows only ES256, as for a passkey of an old release.
ONLY_ES256 = """const create = navigator.credentials.create.bind(navigator.credentials);
navigator.credentials.create = options => {
  if (sessionStorage.es256) options.publicKey.pubKeyCredParams = [{type: 'public-key', alg: -7}];
  return create(options);
};"""


class Admin(Person):
    """A person who uses the Security page."""

    def fill(self, value: str, expected: str = "Read the change") -> None:
        self.page.fill("#new-name", value)
        self.press("Continue", expected)

    def confirm(self, expected: str = "The change is applied") -> None:
        self.press("Confirm with passkey", expected)

    def security(self) -> None:
        self.open("/security")
        check(f"{self.who} opens /security", until(lambda: self.page.is_visible("#lists")))

    def register(self, link: str, label: str) -> str:
        """Register a new passkey with a link and return the comparison code."""
        self.key(label)
        self.open(link)
        self.press("Register passkey", "Passkey registered")
        code = self.page.inner_text("#code")
        check(f"{self.who} sees the code in groups", bool(re.fullmatch(r"(\w{4}-){2}\w{4}", code)))
        return code


def flow(lab: Lab, arguments: argparse.Namespace) -> None:
    previous, older = arguments.previous.resolve(), arguments.older.resolve()
    a, b = Admin(lab, "A", REFUSED), Admin(lab, "B", REFUSED)
    a.page.context.add_init_script(ONLY_ES256)
    print(f"--- upgrade from {previous.name}")
    check("the previous release serves", lab.start(previous, PVE_BROKER_ENROLLMENT_ENABLED="true"))
    link = lab.enrollment("Admin A")
    a.key("A-old")
    a.open(link)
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
    a.shot("second-passkey")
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
    b.shot("comparison-code")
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
    a.shot("removal")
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
    a.shot("after-recovery")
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
    run(parser, flow)


if __name__ == "__main__":
    main()
