"""Run examples/demo.py as a person does, with a software authenticator instead of a browser.

The script, the service and the HTTP calls are real. The tests do not show that a browser accepts the pages.
"""

import os
import re
import signal
import socket
import sqlite3
import subprocess
import sys
import time
from contextlib import closing
from pathlib import Path

import httpx
import pytest
from test_pve_webauthn import SoftwareAuthenticator

DEMO = Path(__file__).resolve().parents[1] / "examples" / "demo.py"
STARTED = "Starting the approval service"
ENROLL = r"http://localhost:\d+/v1/broker/enroll/(\S+)"
DECIDE = r"http://localhost:\d+(/v1/broker/requests/\S+)/approval"
END = "Press Enter to stop"


class Demo:
    """One run in its own process group and with its own temporary directory."""

    def __init__(self, directory: Path, *command: str, **environment: str) -> None:
        self.temporary, self.output = directory / "tmp", directory / "output"
        self.temporary.mkdir()
        with closing(socket.socket()) as probe:
            probe.bind(("127.0.0.1", 0))
            self.port = probe.getsockname()[1]
        # Settings of the shell that must not reach the service or its caller.
        shell = {"PVE_BROKER_NOTIFY_WEBHOOK_FILE": "/missing", "UVICORN_PORT": "1", "http_proxy": "http://127.0.0.1:1"}
        with self.output.open("w") as output:
            self.process = subprocess.Popen(
                [sys.executable, *(command or (str(DEMO),)), "--port", str(self.port)],
                env=os.environ | shell | {"TMPDIR": str(self.temporary)} | environment,
                stdin=subprocess.PIPE, stdout=output, stderr=output, start_new_session=True,
            )  # fmt: skip
        self.browser = httpx.Client(base_url=f"http://localhost:{self.port}", trust_env=False)
        self.browser.headers["Origin"] = f"http://localhost:{self.port}"
        self.authenticator = SoftwareAuthenticator()

    def shows(self, pattern: str) -> re.Match:
        end = time.monotonic() + 90
        while not (found := re.search(pattern, self.output.read_text())):
            running = self.process.poll() is None and time.monotonic() < end
            assert running, f"no {pattern!r} in:\n{self.output.read_text()}"
            time.sleep(0.05)
        return found

    def credential(self, options: str, **kind: object) -> dict:
        challenge = self.browser.get(options).raise_for_status().json()["challenge"]
        origin = self.browser.headers["Origin"]
        return {"credential": self.authenticator.credential(challenge, origin=origin, rp_id="localhost", **kind)}

    def enroll(self) -> None:
        path = f"/v1/broker/enrollments/{self.shows(ENROLL)[1]}"
        body = self.credential(f"{path}/options", registration=True, count=0)
        self.browser.post(f"{path}/complete", json=body).raise_for_status()

    def decide(self, decision: str) -> None:
        path = self.shows(DECIDE)[1]
        if decision == "approved":
            body = self.credential(f"{path}/approval/options")
            self.browser.post(f"{path}/approval", json=body).raise_for_status()
        elif decision == "denied":
            self.browser.post(f"{path}/denial").raise_for_status()
        else:
            [database] = self.temporary.glob("*/broker.sqlite3")
            with closing(sqlite3.connect(database, timeout=10)) as connection, connection:
                assert connection.execute("UPDATE broker_requests SET expires_at = 1").rowcount == 1

    def ends(self, status: int) -> str:
        """Wait for the end. No process and no file can remain."""
        assert self.process.wait(30) == status, self.output.read_text()
        assert list(self.temporary.iterdir()) == []
        with pytest.raises(ProcessLookupError):
            os.killpg(self.process.pid, 0)
        return self.output.read_text()

    def close(self) -> None:
        self.browser.close()
        self.process.stdin.close()
        try:
            os.killpg(self.process.pid, signal.SIGKILL)
        except ProcessLookupError:
            pass
        self.process.wait()


@pytest.fixture
def start(tmp_path):
    runs = []

    def run(*command: str, **environment: str) -> Demo:
        runs.append(Demo(tmp_path, *command, **environment))
        return runs[-1]

    yield run
    for demo in runs:
        demo.close()


@pytest.mark.parametrize("decision", ["approved", "denied", "expired"])
def test_the_terminal_shows_what_happens_after_the_decision(start, decision) -> None:
    demo = start()
    demo.enroll()
    demo.decide(decision)
    demo.shows(END)
    demo.process.stdin.write(b"\n")
    demo.process.stdin.flush()
    output = demo.ends(0)
    assert f"status: {decision}\n    execution_state: not_executed\n" in output
    assert ("certificate: ssh-ed25519-cert-v01@openssh.com " in output) == (decision == "approved")
    assert ("The worker gets nothing" in output) == (decision != "approved")
    assert ("refused: HTTP 4" in output) == (decision != "approved")
    assert "No action ran on any machine." in output
    assert 'site "localhost", name "demo-operator"' in output


@pytest.mark.parametrize("moment", [STARTED, ENROLL, DECIDE, END])
def test_ctrl_c_stops_the_service_and_deletes_the_files(start, moment) -> None:
    demo = start()
    if moment in (DECIDE, END):
        demo.enroll()
    if moment == END:
        demo.decide("denied")
    demo.shows(moment)
    os.killpg(demo.process.pid, signal.SIGINT)  # A terminal also sends it to the whole group.
    output = demo.ends(130)
    assert "You stopped the demo." in output
    assert "Traceback" not in output


@pytest.mark.parametrize("number", [signal.SIGTERM, signal.SIGHUP])
def test_a_signal_to_the_script_alone_also_stops_the_service(start, number) -> None:
    demo = start()
    demo.shows(ENROLL)
    demo.process.send_signal(number)
    demo.ends(130)


def test_a_signal_in_the_start_of_the_service_leaves_no_process(start) -> None:
    code = f"""import os, signal, sys; sys.path[0] = {str(DEMO.parent)!r}; import demo
start = demo.subprocess.Popen
def interrupted(*arguments, **options):
    service = start(*arguments, **options)
    os.kill(os.getpid(), signal.SIGTERM)
    return service
demo.subprocess.Popen = interrupted
sys.exit(demo.main())"""
    assert "STEP 1" not in start("-c", code).ends(130)


def test_an_enrollment_that_nobody_completes_ends_the_demo(start) -> None:
    code = f"import sys; sys.path[0] = {str(DEMO.parent)!r}; import demo; demo.ENROLLMENT_SECONDS = 0; demo.main()"
    assert "No passkey came in 5 minutes" in start("-c", code).ends(1)


def test_a_fault_of_the_service_is_not_shown_as_a_refusal(start) -> None:
    demo = start()
    demo.enroll()
    path = demo.shows(DECIDE)[1]
    [authority] = demo.temporary.glob("*/ca")
    authority.unlink()
    body = demo.credential(f"{path}/approval/options")
    demo.browser.post(f"{path}/approval", json=body).raise_for_status()
    output = demo.ends(1)
    assert "The service failed: HTTP Error 500" in output
    assert "CA key not found" in output
    assert "refused" not in output


def test_a_refusal_after_an_approval_is_a_fault(start) -> None:
    demo = start()
    demo.enroll()
    demo.shows(DECIDE)
    [database] = demo.temporary.glob("*/broker.sqlite3")
    with closing(sqlite3.connect(database, timeout=10)) as connection, connection:
        assert connection.execute("UPDATE broker_requests SET certificate_fetched = 1").rowcount == 1
    demo.decide("approved")
    output = demo.ends(1)
    assert "The service failed: HTTP 409, certificate has already been fetched" in output
    assert "The worker gets nothing" not in output


def test_a_temporary_directory_that_the_service_refuses_is_named_before_the_start(start, tmp_path) -> None:
    directory = tmp_path / "with space"
    directory.mkdir()
    output = start(TMPDIR=str(directory)).ends(1)
    assert "Use: TMPDIR=/tmp uv run" in output
    assert STARTED not in output
    assert list(directory.iterdir()) == []


def test_a_port_in_use_gives_the_command_for_another_port(tmp_path) -> None:
    with closing(socket.create_server(("127.0.0.1", 0))) as server:
        port = server.getsockname()[1]
        command = [sys.executable, str(DEMO), "--port", str(port)]
        done = subprocess.run(command, env=os.environ | {"TMPDIR": str(tmp_path)}, capture_output=True, text=True)
    assert done.returncode == 1
    assert f"Port {port} is in use." in done.stderr
    assert "Traceback" not in done.stderr
    assert list(tmp_path.iterdir()) == []


def test_a_missing_ssh_keygen_is_named_before_the_start(start) -> None:
    output = start(PATH="/missing").ends(1)
    assert "ssh-keygen is missing." in output
    assert STARTED not in output


def test_a_service_that_does_not_start_shows_its_log(start) -> None:
    code = f"""import sys; sys.path[0] = {str(DEMO.parent)!r}; import demo
demo.POLICY = "/missing-policy"; demo.main()"""
    output = start("-c", code).ends(1)
    assert "The service failed" in output
    assert "PVE_BROKER_POLICY_FILE is invalid" in output
