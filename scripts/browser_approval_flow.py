#!/usr/bin/env python3
"""Run enrollment, sign-in, the decisions for both providers and the history page in Chromium.

CI runs it for a change of the pages. To run it by hand:

    uv run --with playwright==1.66.1 python scripts/browser_approval_flow.py

It fails on each script error, console error and violation of the Content Security Policy. In each run it
first proves that it finds them. The broker does not contact a UniFi controller, so the flow needs none.
"""

from __future__ import annotations

import argparse
import json
from contextlib import redirect_stdout
from io import StringIO

from browser_lab import PVE, ROOT, Lab, Person, Provider, agent, check, run, until

UNIFI = Provider("/v1/unifi/requests", agent("agent-firewall"))
SITE, SOURCE, DESTINATION, RULE, OTHER_RULE = (f"00000000-0000-4000-8000-00000000000{n}" for n in range(1, 6))
TARGET = {"site_id": SITE, "source_zone": SOURCE, "destination_zone": DESTINATION}
POLICY = {
    "requesters": {"agent-firewall": "127.0.0.1"}, "executor": "executor-firewall", "executor_sources": ["127.0.0.1"],
    "targets": [TARGET], "allow_reorder": True, "traffic_list_sites": [SITE],
}
OPERATOR_TOKEN = "synthetic-operator-proxy-token-0001"
AFTER = {"source": {"zoneId": SOURCE}, "destination": {"zoneId": DESTINATION}, "enabled": False, "name": "Demo rule"}
BEFORE = AFTER | {"id": RULE, "name": "Old name", "metadata": {"origin": "USER_DEFINED"}}
PORTS = {"name": "Demo ports", "type": "PORTS", "items": [{"type": "PORT_NUMBER", "value": 443}]}
ORDER = {"beforeSystemDefined": [RULE], "afterSystemDefined": [OTHER_RULE]}
RULE_CHANGE = {"operation": "update", "target": TARGET, "policy_id": RULE, "before": BEFORE, "after": AFTER,
               "order": ORDER, "reason": "trial"}
NEW_LIST = {"operation": "traffic_list_create", "site_id": SITE, "list_id": None, "before": None, "after": PORTS,
            "reason": "trial"}
REORDER = {"operation": "reorder", "target": TARGET, "order": ORDER, "reason": "trial",
           "after_order": {"beforeSystemDefined": [OTHER_RULE, RULE], "afterSystemDefined": []}}
# What a control puts into a page of the service, and the fault that the detector must then report.
CONTROLS = (
    ("a script without a fault", '<script nonce="NONCE">0</script>', ""),
    ("an exception", '<script nonce="NONCE">throw new Error("injected")</script>', "script error"),
    ("a rejected promise", '<script nonce="NONCE">Promise.reject(new Error("injected"))</script>', "script error"),
    ("a console error", '<script nonce="NONCE">console.error("injected")</script>', "console error"),
    ("a script that the policy forbids", "<script>0</script>", "policy violation"),
)


def control(lab: Lab, label: str, injected: str, fault: str) -> None:
    """Prove that the detector of the flow fails, or does not fail, on a page with *injected*."""
    person = Person(lab, "control")

    def change(route) -> None:
        reply = route.fetch(url=lab.direct + "/")
        nonce = reply.headers["content-security-policy"].split("'nonce-")[1].split("'")[0]
        code = injected.replace("NONCE", nonce)
        route.fulfill(response=reply, body=reply.text().replace("</body>", code + "</body>"))

    person.page.route(lab.origin + "/", change)
    person.open("/")
    check("the control page has the injected code", person.page.locator("body > script").count() == 2)
    failed = False
    with redirect_stdout(StringIO()) as report:
        try:
            person.healthy(label)
        except SystemExit:
            failed = True
    right = failed == bool(fault) and fault in report.getvalue()
    check(f"control: {label} gives {fault or 'no fault'}", right, "" if right else report.getvalue())
    lab.people.remove(person)
    person.page.context.close()


def decide(a: Person, provider: Provider, request_id: str, deny: bool) -> None:
    """Decide on the open page, then read the stored decision and load the page again."""
    status, name = "denied" if deny else "approved", "PVE" if provider is PVE else "UniFi"
    check(f"the page shows {name}", name in a.page.text_content("#hero-badges"))
    a.decide(request_id, provider=provider, deny=deny)
    a.open(f"{provider.path}/{request_id}/approval")
    check(f"the page shows {status} after a reload", a.page.text_content("#status-pill") == status)
    check("a second decision is not possible", a.page.is_disabled("#approve") and a.page.is_disabled("#deny"))


def flow(lab: Lab, _: argparse.Namespace) -> None:
    (lab.work / "unifi.json").write_text(json.dumps(POLICY))
    check("the service serves both providers", lab.start(
        ROOT, PVE_BROKER_ENROLLMENT_ENABLED="true", UNIFI_BROKER_POLICY_FILE=str(lab.work / "unifi.json"),
        UNIFI_BROKER_OPERATOR_PROXY_TOKEN=OPERATOR_TOKEN))

    print("--- negative controls")
    for row in CONTROLS:
        control(lab, *row)

    print("--- first enrollment, sign-in and sign-out")
    # The TLS frontend adds this header to the requests of an operator.
    a = Person(lab, "A", headers={"X-Unifi-Broker-Operator": OPERATOR_TOKEN})
    a.open("/")
    a.says("No passkey is enrolled yet", "#signin-msg")
    a.key("A-key")
    a.open(lab.enrollment("Admin A"))
    # An authenticator that cannot verify the user refuses the ceremony.
    verification = {"authenticatorId": a.plugged[0], "isUserVerified": False}
    a.cdp.send("WebAuthn.setUserVerified", verification)
    a.page.evaluate("""() => {
      const create = navigator.credentials.create.bind(navigator.credentials);
      navigator.credentials.create = options => {
        window.disabledInAttempt = document.getElementById('enroll').disabled;
        return create(options);
      };
    }""")
    a.press("Enroll passkey", "Passkey enrollment was not completed (NotAllowedError)")
    check("the button is disabled while an attempt runs", a.page.evaluate("window.disabledInAttempt"))
    check("the button is active after a failure", a.page.is_enabled("#enroll"))
    a.cdp.send("WebAuthn.setUserVerified", verification | {"isUserVerified": True})
    a.press("Enroll passkey", "Passkey enrolled")
    check("the button stays disabled after success", a.page.is_disabled("#enroll"))
    a.sign_in()
    a.says("Signed in: Admin A", "#operator-label")
    [cookie] = a.page.context.cookies()

    def history_status() -> int:
        return lab.api.get(lab.direct + "/v1/operator/requests",
                           headers={"Cookie": f"{cookie['name']}={cookie['value']}"}).status

    check("the session reads the history", history_status() == 200)
    a.page.click("#logout-btn")
    check("A signs out", until(lambda: a.page.is_visible("#signin-view")))
    check("the ended session does not read the history", history_status() == 401)
    a.healthy("enrollment, sign-in and sign-out")

    print("--- decisions for PVE")
    decide(a, PVE, a.request(), deny=False)
    a.shot("pve-approved")
    decide(a, PVE, a.request("ct.reboot"), deny=True)
    a.healthy("decisions for PVE")

    print("--- decisions for UniFi")
    decide(a, UNIFI, a.propose(UNIFI, RULE_CHANGE), deny=False)
    a.shot("unifi-approved")
    decide(a, UNIFI, a.propose(UNIFI, NEW_LIST), deny=True)
    a.healthy("decisions for UniFi")

    print("--- history")
    waiting = a.propose(UNIFI, REORDER)
    a.says(OTHER_RULE, "#primary-sections")
    a.sign_in()
    check("one request is pending", a.page.text_content("#pending-heading") == "Pending approval (1)")
    rows = a.page.locator("#history-body tr")

    def shows(label: str, *expected: str) -> None:
        """Compare the provider and the status of each row, without their order."""
        def seen() -> list[str]:
            return sorted(" ".join(row.locator(".pill").all_text_contents()[:2]) for row in rows.all())
        shown = until(lambda: seen() == sorted(expected), 10)
        check(f"the history shows {label}", shown, "" if shown else str(seen()))

    unifi = ("UniFi approved", "UniFi denied", "UniFi pending")
    shows("all requests", "PVE approved", "PVE denied", *unifi)
    a.shot("history")
    a.page.get_by_role("button", name="UniFi (3)", exact=True).click()
    shows("one provider", *unifi)
    a.page.select_option("#status-filter", "denied")
    shows("one status", "UniFi denied")
    a.page.get_by_role("link", name="Review").click()
    a.says(OTHER_RULE, "#primary-sections")
    decide(a, UNIFI, waiting, deny=True)


if __name__ == "__main__":
    run(argparse.ArgumentParser(description=__doc__.splitlines()[0]), flow)
