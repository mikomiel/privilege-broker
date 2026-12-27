"""Check the sample node files inside the clean container that run.sh builds.

A real SSH daemon, a certificate with the broker's own options and real sudo
are used. Only the container tool is a substitute. All keys are synthetic.
"""

import json
import subprocess
import sys
import tempfile
import time
from collections.abc import Callable
from importlib.util import find_spec
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, NoEncryption, PrivateFormat, PublicFormat

from privilege_broker.pve.authorization import (
    CapabilityProfile,
    CertificateCommandBuilder,
    CertificatePolicy,
    LeaseFactory,
    LeaseSigner,
    create_request,
)
from privilege_broker.pve.common import b64encode, load_policy

ETC = Path("/etc/privilege-broker")
ACCOUNT = "pve-ai-ops"
PCT_LOG = Path("/var/log/fake-pct.log")
# The start of systemd empties /tmp.
WORK = Path(tempfile.mkdtemp(dir="/var/tmp"))
SIGNER = LeaseSigner.generate()
#: The wait in the guide; longer than LoginGraceTime in sshd_config.
WAIT_SECONDS = 30


def check(name: str, passed: bool, detail: object = "") -> None:
    print(f"{'PASS' if passed else 'FAIL'}: {name}", flush=True)
    if not passed:
        sys.exit(f"{name}: {detail}")


def run(*argv: str, **options) -> subprocess.CompletedProcess[str]:
    return subprocess.run(argv, capture_output=True, text=True, timeout=30, **options)


def replace_line(text: str, old: str, new: str) -> str:
    assert text.count(old) == 1, old
    return text.replace(old, new)


def request_document(action: str, ct_id: int) -> str:
    # The policy of the signer is wider than the policy of the node.
    policy_path = WORK / "signer-policy.json"
    policy_path.write_text(json.dumps({"version": 2, "grants": {action: [ct_id]}, "snapshot_retention_days": 7}))
    public = Ed25519PrivateKey.generate().public_key().public_bytes(Encoding.OpenSSH, PublicFormat.OpenSSH).decode()
    request = create_request(
        action, ct_id, "Synthetic check", "example-agent", "127.0.0.1", "example-client", public, "example-node"
    )
    factory = LeaseFactory(SIGNER, load_policy(policy_path))
    lease = factory.create_lease(request, CapabilityProfile.OPERATE, [action], [ct_id])
    return json.dumps(
        {"action": action, "ct_id": ct_id, "lease": lease.to_claims(), "signature": b64encode(lease.signature)}
    )


def ssh_argv(*command: str, certificate: bool = True, shared: str = "") -> list[str]:
    options = ["-F", "/dev/null", "-i", str(WORK / "user"), "-p", "2222"]
    values = ["BatchMode=yes", "IdentitiesOnly=yes", "StrictHostKeyChecking=yes"]
    values += [f"UserKnownHostsFile={WORK / 'known_hosts'}", "SetEnv=PYTHONPATH=/tmp LD_PRELOAD=/tmp/x.so"]
    values += [f"CertificateFile={WORK / 'certificate.pub'}"] if certificate else []
    for value in values:
        options += ["-o", value]
    options += ["-S", str(WORK / shared)] if shared else []
    return ["ssh", *options, f"{ACCOUNT}@127.0.0.1", *command]


def ssh(document: str, *command: str, **options: bool | str) -> subprocess.CompletedProcess[str]:
    return run(*ssh_argv(*command, **options), input=document)


def wait_for(condition: Callable[[], bool], seconds: int = 10) -> bool:
    deadline = time.monotonic() + seconds
    while not condition() and time.monotonic() < deadline:
        time.sleep(0.1)
    return condition()


def sudo_pct(arguments: str) -> subprocess.CompletedProcess[str]:
    """Call the container tool as the account, without the dispatcher."""
    argv = ["sudo", "-n", "/usr/sbin/pct", *arguments.split()]
    return run("setpriv", f"--reuid={ACCOUNT}", f"--regid={ACCOUNT}", "--clear-groups", *argv)


def pct_calls() -> list[str]:
    return PCT_LOG.read_text().splitlines() if PCT_LOG.exists() else []


def prepare() -> None:
    ca = WORK / "ca"
    assert run("ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", str(ca)).returncode == 0
    (ETC / "user_ca.pub").write_text(Path(f"{ca}.pub").read_text())
    (ETC / "lease.pub").write_text(SIGNER.public_key_openssh() + "\n")
    key = Ed25519PrivateKey.generate()
    (WORK / "user").touch(mode=0o600)
    (WORK / "user").write_bytes(key.private_bytes(Encoding.PEM, PrivateFormat.OpenSSH, NoEncryption()))
    (WORK / "user.pub").write_bytes(key.public_key().public_bytes(Encoding.OpenSSH, PublicFormat.OpenSSH))
    builder = CertificateCommandBuilder(CertificatePolicy(source="127.0.0.1/32"))
    signed = run(*builder.build_argv(str(ca), str(WORK / "user.pub"), "1"))
    assert signed.returncode == 0, signed.stderr
    # ssh loads user-cert.pub without being asked, which would hide a missing certificate.
    (WORK / "user-cert.pub").rename(WORK / "certificate.pub")
    # The container has only a loopback address.
    config = (ETC / "sshd_config").read_text()
    config = replace_line(config, "ListenAddress 192.0.2.10", "ListenAddress 127.0.0.1")
    config = replace_line(config, f"{ACCOUNT}@198.51.100.88", f"{ACCOUNT}@127.0.0.1")
    (ETC / "sshd_config").write_text(config)
    host_key = Path("/etc/ssh/ssh_host_ed25519_key.pub").read_text()
    (WORK / "known_hosts").write_text(f"[127.0.0.1]:2222 {host_key}")


def main() -> None:
    check(f"the wheel runs on the system Python {sys.version.split()[0]}", sys.version_info >= (3, 11))
    present = [name for name in ("fastapi", "pydantic", "slowapi", "uvicorn", "webauthn") if find_spec(name)]
    check("the server packages are absent", not present, present)
    prepare()
    result = run("/usr/sbin/visudo", "-c")
    check("the sudo rules parse", result.returncode == 0, result.stderr)
    result = run("/usr/sbin/sshd", "-t", "-f", str(ETC / "sshd_config"))
    check("the SSH configuration parses", result.returncode == 0, result.stderr)
    log = WORK / "sshd.log"
    daemon = subprocess.Popen(["/usr/sbin/sshd", "-D", "-E", str(log), "-f", str(ETC / "sshd_config")])
    time.sleep(1)

    document = request_document("ct.start", 7001)
    first = ssh(document)
    check("a valid lease runs the operation as root", pct_calls() == ["root start 7001"], (first, log.read_text()))
    check("the first result is not a replay", first.returncode == 0 and "replayed" not in json.loads(first.stdout))
    second = ssh(document)
    check("the same lease returns the stored result", json.loads(second.stdout).get("replayed") is True, second)
    check("the replay did not run the operation", pct_calls() == ["root start 7001"], pct_calls())

    result = ssh("", "id")
    check("a requested command is ignored", result.returncode != 0 and "uid=" not in result.stdout, result)
    result = ssh(request_document("ct.start", 7001), certificate=False)
    check("a key without a certificate is refused", "Permission denied" in result.stderr, result)
    result = ssh(request_document("ct.start", 7002))
    check("a container without a grant is refused", "not permitted by the dispatcher policy" in result.stdout, result)
    check("no refusal reached the container tool", pct_calls() == ["root start 7001"], pct_calls())

    result = ssh(request_document("ct.snapshot", 7001))
    check("a snapshot has a broker name", pct_calls()[-1].startswith("root snapshot 7001 broker-"), result)
    # The same call works for a granted command, so a refusal below comes from the rules.
    result = sudo_pct("start 7001")
    check("sudo permits: pct start 7001", result.returncode == 0 and pct_calls()[-1] == "root start 7001", result)
    calls = pct_calls()
    for arguments in ("start 7002", "stop 7001", "start 7001 --debug", "delsnapshot 7001 manual", "snapshot 7001 x"):
        result = sudo_pct(arguments)
        # No passwordless rule matches, and the account has no password.
        refused = result.returncode == 1 and result.stderr == "sudo: a password is required\n"
        check(f"sudo refuses: pct {arguments}", refused and pct_calls() == calls, result)
    check_stop(daemon, log)


def open_connection(name: str, *options: str) -> None:
    ssh, *rest = ssh_argv(shared=name)
    subprocess.Popen([ssh, "-M", "-N", *options, *rest], stdin=subprocess.DEVNULL)


def hold_in_authentication(name: str) -> None:
    """Connect now, but exchange the first byte only when the file <name>.go exists."""
    script = WORK / f"{name}.sh"
    script.write_text(
        f"""exec 3<>/dev/tcp/127.0.0.1/2222
while [ ! -e {WORK / name}.go ]; do sleep 0.1; done
cat <&0 >&3 &
exec cat <&3
"""
    )
    open_connection(name, "-o", f"ProxyCommand=bash {script}")


def check_stop(daemon: subprocess.Popen, log: Path) -> None:
    """Follow the guide's steps to stop all access while connections are open."""

    def close_connections() -> int:
        return run("pkill", "-u", ACCOUNT, "sshd").returncode

    def refused(name: str) -> bool:
        calls = pct_calls()
        result = ssh(request_document("ct.start", 7001), shared=name)
        return result.returncode == 255 and "Connection refused" in result.stderr and pct_calls() == calls

    open_connection("open")
    check("a connection is open", wait_for((WORK / "open").exists))
    accepted = log.read_text().count("Connection from")
    hold_in_authentication("early")
    hold_in_authentication("late")
    check("two connections authenticate", wait_for(lambda: log.read_text().count("Connection from") == accepted + 2))

    # The unit has KillMode=process, so a stop signals only the main process.
    daemon.terminate()
    daemon.wait(timeout=10)
    stopped = time.monotonic()
    count = len(pct_calls())
    result = ssh(request_document("ct.reboot", 7001), shared="open")
    check("the open connection still works after the stop", pct_calls()[count:] == ["root reboot 7001"], result)

    slow = Path("/run/slow-pct")
    slow.touch()
    with subprocess.Popen(
        ssh_argv(shared="open"), stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True
    ) as running:
        running.stdin.write(request_document("ct.start", 7001))
        running.stdin.close()
        check("an operation runs", wait_for(lambda: pct_calls()[count + 1 :] == ["root start 7001"]))
        check("the first pkill finds the connection", close_connections() == 0)
    calls = pct_calls()
    check("the operation was still running", calls[-1] == "root start 7001", calls)
    check("the open connection is closed", refused("open"))
    check("the running operation ends", wait_for(lambda: pct_calls() == [*calls, "finished start 7001"]), pct_calls())
    slow.unlink()

    # This is why the guide waits and repeats pkill.
    (WORK / "early.go").touch()
    check("a held connection can still authenticate", wait_for((WORK / "early").exists), log.read_text())
    result = ssh(request_document("ct.reboot", 7001), shared="early")
    check("it accepts a lease after the first pkill", pct_calls()[-1] == "root reboot 7001", result)
    time.sleep(max(0, stopped + WAIT_SECONDS - time.monotonic()))
    check("the second pkill finds it", close_connections() == 0)
    check("it is closed", refused("early"))
    (WORK / "late.go").touch()
    check("no connection can authenticate after the wait", not wait_for((WORK / "late").exists))
    check("the next lease is refused", refused("late"))


def systemd_started() -> bool:
    # "--wait" does not wait for a systemd that does not answer yet.
    return run("systemctl", "is-system-running", "--wait").stdout.strip() in ("running", "degraded")


def check_return() -> None:
    """Change the version with the real command, in a container with systemd."""
    # Before this, systemd-run has no system bus.
    check("systemd completed its start", wait_for(systemd_started, 30))
    prepare()
    link = Path("/usr/local/lib/privilege-broker")
    wrapper = Path("/usr/local/libexec/pve-typed-dispatcher")
    # systemd must not replace a variable of the shell: an empty limit is an error.
    text = replace_line(wrapper.read_text(), "\nexec ", "\nLIMIT=30\nexec ")
    wrapper.write_text(replace_line(text, " /etc/pve/lxc\n", ' /etc/pve/lxc --command-timeout "${LIMIT}"\n'))

    def go(version: str) -> subprocess.CompletedProcess[str]:
        command = f"{link}-releases/{version}/bin/privilege-broker-updater return"
        return run("script", "-qec", command, "/dev/null", input="y\n")

    result = go("1.0.0")
    print(result.stdout)
    done = "The next SSH session uses the dispatcher of 2.0.0" in result.stdout and link.resolve().name == "2.0.0"
    check("the other dispatcher checks the node and is current", result.returncode == 0 and done, result)
    check("the check made no claim database", not list(Path("/var/lib/privilege-broker-dispatcher").iterdir()))
    (ETC / "policy.json").chmod(0o600)  # Root can still read it, so the check must run as the account.
    result = go("2.0.0")
    reason = f"1.0.0 does not start with the settings of {wrapper}: policy file"
    refused = result.returncode == 1 and reason in result.stdout
    check("a policy that the account cannot read is refused", refused, result)
    check("the version did not change", link.resolve().name == "2.0.0")


if __name__ == "__main__":
    check_return() if sys.argv[1:] == ["return"] else main()
