"""Try privilege-broker on your own computer: make a passkey, then approve or deny a request of an agent.

    uv run --extra server python examples/demo.py

You need Linux or macOS, git, uv, ssh-keygen and a browser on the same computer. Proxmox VE is not necessary.
If the script runs on another computer over SSH, connect with: ssh -L 8765:localhost:8765 HOST

An approval needs your passkey. A denial does not.

The script starts the real service on http://localhost, on the loopback interface only. Browsers permit passkeys
there without a certificate. All keys and names are new and synthetic, and all files are in a temporary directory.
The script stops the service and deletes the files when it ends, also after Ctrl+C or an error.

The script plays two programs. The agent asks for the restart of a container and reads only the status of its request.
After your decision, the worker asks for the lease and the SSH certificate. The agent never holds them. Without a
Proxmox VE host the worker cannot use them, so no action runs.

Do not deploy the service in this way. In a deployment, a TLS proxy verifies the client certificate of the caller and
sets the two identity headers. Here the script sets them itself. See docs/configuration.md.
"""

import argparse
import json
import os
import secrets
import shutil
import signal
import socket
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.request
from contextlib import contextmanager
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import (
    Encoding,
    NoEncryption,
    PrivateFormat,
    PublicFormat,
    load_ssh_public_identity,
)

from privilege_broker.pve.authorization import CertificateCommandBuilder, CertificatePolicy

POLICY = Path(__file__).with_name("pve-policy.json")
COMMAND = "uv run --extra server python examples/demo.py"
OPERATOR = "demo-operator"
CONTAINER = 7001
# What a TLS proxy sets after it verified the client certificate. The agent and the worker share it.
IDENTITY = {"X-Pve-Broker-Mtls-Identity": "demo-agent", "X-Pve-Broker-Mtls-Source-Ip": "192.0.2.10"}
ENROLLMENT_SECONDS = 300  # The service closes an open enrollment after this time.
POLL_SECONDS = 1
STOP_SIGNALS = (signal.SIGINT, signal.SIGTERM, signal.SIGHUP)


class Refused(Exception):
    """The service answered, but it refused the call."""


class Api:
    """Calls the service as a program. The browser does not use this class."""

    def __init__(self, port: int) -> None:
        self.url = f"http://127.0.0.1:{port}"
        # Without the proxies of the environment, so that no call leaves this computer.
        self.opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))

    def text(self, method: str, path: str, headers: dict, body: dict | None = None) -> str:
        data = None if body is None else json.dumps(body).encode()
        headers = headers | {"Content-Type": "application/json"}
        call = urllib.request.Request(self.url + path, method=method, headers=headers, data=data)
        try:
            with self.opener.open(call, timeout=15) as reply:
                return reply.read().decode()
        except urllib.error.HTTPError as error:
            if error.code >= 500:  # A fault and not a refusal.
                raise
            with error:
                raise Refused(f"HTTP {error.code}, {json.load(error)['detail']}") from None

    def json(self, method: str, path: str, headers: dict, body: dict | None = None) -> dict:
        return json.loads(self.text(method, path, headers, body))


def on_stop_signals(handler) -> None:
    for number in STOP_SIGNALS:
        signal.signal(number, handler)


def stop(*_: object) -> None:
    """End the demo at the first signal. A second Ctrl+C must not interrupt the cleanup."""
    on_stop_signals(signal.SIG_IGN)
    raise KeyboardInterrupt


def port_in_use(port: int) -> bool:
    """Look at IPv4 and IPv6, because the browser can use each of them for localhost."""
    try:
        socket.create_connection(("localhost", port), timeout=2).close()
    except OSError:
        return False
    return True


def usable_for_keys(directory: str) -> bool:
    """Ask the rule of the service, which refuses for example a space in the path of a key."""
    try:
        policy = CertificatePolicy(source="192.0.2.10/32")
        CertificateCommandBuilder(policy).build_argv(f"{directory}/ca", f"{directory}/key", "1")
    except ValueError:
        return False
    return True


def settings(state: Path, port: int, enrollment_key: str, monitoring_token: str) -> dict[str, str]:
    """Write the keys and files of a new broker and return its environment."""
    lease_key, ca_key = Ed25519PrivateKey.generate(), Ed25519PrivateKey.generate()
    (state / "lease.pem").write_bytes(lease_key.private_bytes(Encoding.PEM, PrivateFormat.PKCS8, NoEncryption()))
    (state / "ca").write_bytes(ca_key.private_bytes(Encoding.PEM, PrivateFormat.OpenSSH, NoEncryption()))
    (state / "monitoring-token").write_text(monitoring_token)
    (state / "labels.json").write_text(json.dumps({"version": 1, "containers": {str(CONTAINER): "demo-web"}}))
    name, address = IDENTITY.values()
    # Nothing else, so that settings of your shell, for example a webhook, have no effect.
    return {
        "PATH": os.environ["PATH"],
        "TMPDIR": str(state),
        "PVE_BROKER_DATABASE": str(state / "broker.sqlite3"),
        "PVE_BROKER_LEASE_KEY_PATH": str(state / "lease.pem"),
        "PVE_BROKER_CA_KEY_PATH": str(state / "ca"),
        "PVE_BROKER_CERT_SOURCE": f"{address}/32",
        "PVE_BROKER_POLICY_FILE": str(POLICY),
        "PVE_BROKER_LABELS_FILE": str(state / "labels.json"),
        "PVE_BROKER_RP_ID": "localhost",
        "PVE_BROKER_ORIGIN": f"http://localhost:{port}",
        "PVE_BROKER_ENROLLMENT_ENABLED": "true",
        "PVE_BROKER_ENROLLMENT_KEY": enrollment_key,
        "PVE_BROKER_MTLS_CLIENTS_JSON": json.dumps({name: address}),
        "PVE_BROKER_MONITORING_TOKEN_FILE": str(state / "monitoring-token"),
        # No hold after the approval, so that the demo continues at once.
        "PVE_BROKER_APPROVAL_HOLD_SECONDS": "0",
    }


@contextmanager
def running_service(state: Path, port: int, environment: dict[str, str]):
    """Run the real service and stop it at the end. Show its log if it fails."""
    command = [sys.executable, "-m", "uvicorn", "privilege_broker.pve.service:create_broker_app_from_env",
               "--factory", "--host", "127.0.0.1", "--port", str(port), "--http", "h11", "--no-proxy-headers",
               "--timeout-graceful-shutdown", "2"]  # fmt: skip
    api = Api(port)
    log = state / "service.log"
    # A signal must wait until the cleanup below owns the process.
    early_signals = []
    on_stop_signals(lambda *_: early_signals.append(True))
    with log.open("w") as output:
        service = subprocess.Popen(
            command, cwd=state, env=environment, stdin=subprocess.DEVNULL, stdout=output, stderr=output
        )
    try:
        try:
            on_stop_signals(stop)
            if early_signals:
                stop()
            deadline = time.monotonic() + 60
            while True:
                try:
                    api.text("GET", "/health", {})
                    break
                except OSError:
                    if service.poll() is not None or time.monotonic() > deadline:
                        raise
                    time.sleep(0.1)
            yield api
        finally:
            try:
                on_stop_signals(signal.SIG_IGN)
            finally:  # Also if a signal came in the line above.
                service.terminate()
                try:
                    service.wait(10)
                except subprocess.TimeoutExpired:
                    service.kill()
                    service.wait()
    except (OSError, Refused) as error:  # The log is complete only after the stop.
        lines = "\n".join(log.read_text(errors="replace").splitlines()[-15:])
        raise SystemExit(f"The service failed: {error}\nThe end of its log:\n{lines}") from None


def enroll(api: Api, port: int, enrollment_key: str, monitoring_token: str) -> None:
    """Let the person make the first passkey of this broker."""
    key = {"X-Broker-Enrollment-Key": enrollment_key}
    enrollment = api.json("POST", "/v1/broker/enrollments", key, {"operator": OPERATOR})
    print(f"""
STEP 1 of 3: make a passkey
  Open this link in your browser and click "Enroll passkey":

    http://localhost:{port}/v1/broker/enroll/{enrollment["enrollment_id"]}

  Then come back to this terminal.
  Waiting for your passkey, 5 minutes at most. Ctrl+C stops the demo.""")
    deadline = time.monotonic() + ENROLLMENT_SECONDS
    done = 'privilege_broker_audit_events_total{event="passkey_enrolled"} 1'
    while done not in api.text("GET", "/metrics", {"Authorization": f"Bearer {monitoring_token}"}).splitlines():
        if time.monotonic() > deadline:
            raise SystemExit(f"No passkey came in 5 minutes, and the link is closed. Start again: {COMMAND}")
        time.sleep(POLL_SECONDS)
    print("  The service has your passkey.")


def request_and_wait(api: Api) -> None:
    """Ask for an operation as the agent, wait for the decision and show what the worker gets."""
    # A deployment keeps the private key for the worker. The certificate is valid only together with it.
    public_key = Ed25519PrivateKey.generate().public_key().public_bytes(Encoding.OpenSSH, PublicFormat.OpenSSH)
    request = api.json("POST", "/v1/broker/requests", IDENTITY, {
        "action": "ct.reboot", "ct_id": CONTAINER, "requester": "Demo agent", "ssh_public_key": public_key.decode(),
        "reason": "The demo website does not answer. A restart of its container can repair it."})  # fmt: skip
    path = f"/v1/broker/requests/{request['request_id']}"
    print(f"""
STEP 2 of 3: decide
  The agent asks for permission to restart container {CONTAINER}. It has no access now.
  Open this link, read the request, then click "Approve with passkey" or "Deny":

    {request["approval_url"]}

  Then come back to this terminal.
  Waiting for your decision, 5 minutes at most. Ctrl+C stops the demo.""")
    while (view := api.json("GET", path, IDENTITY))["status"] == "pending":
        time.sleep(POLL_SECONDS)

    print(f"""
STEP 3 of 3: what happens after your decision
  The agent reads only the status of its request:
    status: {view["status"]}
    execution_state: {view["execution_state"]}

  The worker is a separate program that does the approved work. In this demo, the
  script plays both the agent and the worker, under one identity.
  The worker asks for the lease and the SSH certificate:""")
    try:
        lease = api.json("GET", f"{path}/lease", IDENTITY)
        reply = api.json("POST", f"{path}/certificate", IDENTITY, {"ssh_public_key": public_key.decode()})
    except Refused as refusal:
        if view["status"] not in ("denied", "expired"):
            raise  # After an approval, a refusal is a fault.
        print(f"    refused: {refusal}")
        print("  The worker gets nothing, so nothing can run.")
        return
    certificate = load_ssh_public_identity(reply["certificate"].encode())
    limits = {name.decode(): value.decode() for name, value in certificate.critical_options.items()}
    print(f"""\
    lease: signed, only for {", ".join(lease["action_classes"])} on container {lease["target_cts"][0]}, \
{lease["max_dispatches"]} use
    certificate: {reply["certificate"][:60]}...
      ends in {certificate.valid_before - int(time.time())} seconds
      only from {limits["source-address"]}
      only for the command {limits["force-command"]}
  With a Proxmox VE host, the worker could now restart this one container, one time.""")


def main(arguments: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Make a passkey, then approve or deny a request of an agent.")
    parser.add_argument("--port", type=int, default=8765, help="port on localhost (default: %(default)s)")
    port = parser.parse_args(arguments).port
    if not 1024 <= port <= 65535:
        parser.error("the port must be from 1024 to 65535")
    if shutil.which("ssh-keygen") is None:
        sys.exit("ssh-keygen is missing. Install the OpenSSH client, for example the package openssh-client.")
    if port_in_use(port):
        other = port + 1 if port < 65535 else port - 1
        sys.exit(f"Port {port} is in use. Use another one: {COMMAND} --port {other}")

    if not usable_for_keys(tempfile.gettempdir()):
        sys.exit(f"The path of the temporary directory has a space or special character. Use: TMPDIR=/tmp {COMMAND}")

    sys.stdout.reconfigure(line_buffering=True)
    on_stop_signals(stop)
    enrollment_key, monitoring_token = secrets.token_urlsafe(32), secrets.token_urlsafe(32)
    os.umask(0o077)  # ssh-keygen accepts the key of the certificate authority only if no other account can read it.
    print("Starting the approval service on this computer. No action runs on any machine in this demo.")
    try:
        with tempfile.TemporaryDirectory(prefix="broker-demo-") as directory:
            state = Path(directory)
            environment = settings(state, port, enrollment_key, monitoring_token)
            with running_service(state, port, environment) as api:
                enroll(api, port, enrollment_key, monitoring_token)
                request_and_wait(api)
                try:
                    input("\nPress Enter to stop the service and delete its files. ")
                except EOFError:  # There is no terminal.
                    print()
    except KeyboardInterrupt:
        print("\nYou stopped the demo.")
        return 130
    finally:
        print(f"""
The service is stopped and its files are deleted. No action ran on any machine.
If you made a passkey, you can delete it from your password manager or security key:
site "localhost", name "{OPERATOR}".""")
    return 0


if __name__ == "__main__":
    sys.exit(main())
