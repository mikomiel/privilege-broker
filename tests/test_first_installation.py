"""The sample TLS frontend and the first-installation guide must agree with the product.

The nginx tests read the sample as text. They evaluate its blocks with the
inheritance rule of nginx, so they need neither nginx nor the network.
"""

import ast
import json
import os
import re
import shlex
import subprocess
from pathlib import Path

import pytest
from cryptography import x509
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
from fastapi.testclient import TestClient

from privilege_broker.core.identity import TrustedProxyMtlsExtractor
from privilege_broker.core.limits import CLIENT_ADDRESS_HEADER
from privilege_broker.core.monitoring import load_token
from privilege_broker.pve.common import load_policy
from privilege_broker.pve.service import create_broker_app_from_env

ROOT = Path(__file__).parents[1]
NGINX = (ROOT / "examples/frontend/nginx.conf").read_text()
GUIDE = (ROOT / "docs/first-installation.md").read_text()
PRODUCT = ROOT / "privilege_broker"
UNIT_FILE = ROOT / "examples/updater/privilege-broker.container"
UNIT = UNIT_FILE.read_text()
MOVE = "Move an existing podman run installation"

IDENTITY = TrustedProxyMtlsExtractor._IDENTITY_HEADER
SOURCE = TrustedProxyMtlsExtractor._SOURCE_HEADER
ADDRESS = CLIENT_ADDRESS_HEADER.lower()
REMOVED = '""'
# The value that each server block must set. The key is the port of the block.
TRUSTED = {
    IDENTITY: {"443": REMOVED, "8443": "$ssl_client_s_dn"},
    SOURCE: {"443": REMOVED, "8443": "$remote_addr"},
    ADDRESS: {"443": "$remote_addr", "8443": "$remote_addr"},
    "x-unifi-broker-operator": {"443": REMOVED, "8443": REMOVED},
    "x-broker-enrollment-key": {"443": REMOVED, "8443": REMOVED},
    "authorization": {"443": REMOVED, "8443": REMOVED},
}
# The service reads these too, but they say nothing about who the caller is.
PLAIN = {
    "origin", "idempotency-key", "execution-report", "x-unifi-executor-capabilities",
    "x-pve-executor-capabilities", "component-version", "mcp-server-version",
}


def _headers_that_the_service_reads() -> set[str]:
    """Collect each name in request.headers.get(...), headers.getlist(...) and a Header() parameter."""
    trees = [ast.parse(path.read_text()) for path in sorted(PRODUCT.rglob("*.py"))]
    constants = {
        target.id: node.value.value
        for tree in trees
        for node in ast.walk(tree)
        if isinstance(node, ast.Assign) and isinstance(node.value, ast.Constant)
        for target in node.targets
        if isinstance(target, ast.Name)
    }
    names = set()
    for node in (node for tree in trees for node in ast.walk(tree)):
        if isinstance(node, ast.FunctionDef | ast.AsyncFunctionDef):
            positional = node.args.posonlyargs + node.args.args
            pairs = list(zip(reversed(positional), reversed(node.args.defaults), strict=False))
            pairs += zip(node.args.kwonlyargs, node.args.kw_defaults, strict=True)
            for argument, default in pairs:
                if isinstance(default, ast.Call) and ast.unparse(default.func).endswith("Header"):
                    names.add(argument.arg.replace("_", "-"))
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute):
            owner = ast.unparse(node.func.value)
            # "response" is a reply that the client of the agent reads.
            read = node.func.attr in {"get", "getlist"} and re.search(r"headers$", owner)
            if not read or owner == "response.headers":
                continue
            match node.args[0]:
                case ast.Constant(value=str(name)):
                    names.add(name)
                case ast.Name(id=name) | ast.Attribute(attr=name):
                    names.add(constants[name])
                case other:
                    pytest.fail(f"the test cannot read the header name {ast.unparse(other)}")
    return {name.lower() for name in names}


def _parse(text: str) -> list:
    """Return the directives as [words, block or None]."""
    tokens = iter(re.findall(r'#[^\n]*|"[^"]*"|[{};]|[^\s{};"]+', text))

    def block() -> list:
        found, words = [], []
        for token in tokens:
            if token.startswith("#"):
                continue
            if token == "}":
                return found
            if token in {";", "{"}:
                found.append([words, block() if token == "{" else None])
                words = []
            else:
                words.append(token)
        return found

    return block()


def _values(block: list, name: str) -> list[list[str]]:
    return [words[1:] for words, _ in block if words[0] == name]


def _inherited(blocks: list[list], name: str) -> list[list[str]]:
    """Return the directives of the innermost block that has one, as nginx does."""
    return next((found for block in reversed(blocks) if (found := _values(block, name))), [])


def _servers(text: str) -> dict[str, tuple[list, list]]:
    [http] = [block for words, block in _parse(text) if words == ["http"]]
    servers = [block for words, block in http if words == ["server"]]
    return {_values(server, "listen")[0][0]: (http, server) for server in servers}


def _faults(text: str) -> list[str]:
    """Say what a client could send to the service through a location of the sample."""
    faults, servers = [], _servers(text)
    if servers.keys() != {"443", "8443"}:
        faults.append("the server blocks are not known")
    for port, (http, server) in servers.items():
        for words, location in ((words, block) for words, block in server if words[0] == "location"):
            if not _values(location, "proxy_pass"):
                continue
            where, blocks = f"{port} {' '.join(words[1:])}", [http, server, location]
            if _inherited(blocks, "proxy_pass_request_headers") != [["off"]]:
                faults.append(f"{where}: forwards all headers")
            headers = [(name.lower(), value) for name, value in _inherited(blocks, "proxy_set_header")]
            for name, expected in TRUSTED.items():
                if [value for header, value in headers if header == name] != [expected.get(port)]:
                    faults.append(f"{where}: {name}")
            for name, value in headers:
                own = {f"$http_{name.replace('-', '_')}", "$host"}
                if name not in TRUSTED and value not in own:
                    faults.append(f"{where}: {name} has the value of another header")
    return faults


def test_each_header_that_the_service_reads_is_classified() -> None:
    # A new header needs a decision: must the frontend set it, remove it or forward it?
    assert _headers_that_the_service_reads() == TRUSTED.keys() | PLAIN


def test_the_frontend_controls_each_trusted_header_on_each_route() -> None:
    assert _faults(NGINX) == []


@pytest.mark.parametrize("header", TRUSTED)
@pytest.mark.parametrize("port", ["443", "8443"])
def test_the_check_finds_a_header_that_is_no_longer_controlled(port: str, header: str) -> None:
    start = NGINX.index(f"listen {port} ssl;")
    line = re.compile(rf"^ *proxy_set_header {header} .*\n", re.MULTILINE | re.IGNORECASE)
    changed = NGINX[:start] + line.sub("", NGINX[start:], count=1)
    assert len(changed) < len(NGINX)
    assert any(fault.startswith(port) and fault.endswith(header) for fault in _faults(changed))


def test_the_check_finds_a_location_that_drops_the_inherited_lines() -> None:
    changed = NGINX.replace("proxy_pass http", "proxy_set_header Host $host; proxy_pass http", 1)
    assert len(_faults(changed)) == len(TRUSTED)


def test_the_check_finds_forwarded_headers() -> None:
    assert _faults(NGINX.replace("proxy_pass_request_headers off;", "", 1))


def test_only_the_agent_port_takes_an_identity_and_only_from_a_verified_certificate() -> None:
    http, agents = _servers(NGINX)["8443"]
    assert _values(agents, "ssl_verify_client") == [["on"]]
    assert _values(agents, "ssl_client_certificate") == [["/etc/nginx/broker/broker-ca.pem"]]
    _, browsers = _servers(NGINX)["443"]
    assert not [words for block in (http, browsers) for words, _ in block if words[0].startswith("ssl_verify")]


def _ports(path: str) -> set[str]:
    """Return the ports whose locations forward *path*."""
    found = set()
    for port, (_, server) in _servers(NGINX).items():
        for words, location in ((words, block) for words, block in server if words[0] == "location"):
            matches = re.search(words[2], path) if words[1] == "~" else path.startswith(words[1])
            if matches and _values(location, "proxy_pass"):
                found.add(port)
    return found


def _blocks(heading: str) -> list[str]:
    [text] = re.findall(rf"^## {heading}.*?(?=^## )", GUIDE, re.MULTILINE | re.DOTALL)
    return re.findall(r"^```sh\n(.*?)^```", text, re.MULTILINE | re.DOTALL)


def _guide_blocks(section: int) -> list[str]:
    return _blocks(rf"{section}\. ")


def _unit(key: str) -> list[str]:
    """Return the values of *key* in the sample unit of the service."""
    return re.findall(rf"^{key}=(.*)$", UNIT, re.MULTILINE)


@pytest.fixture
def host(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    """Run the commands of steps 2 to 4 below *tmp_path*, and set the environment of the service."""
    (tmp_path / "root").mkdir()
    (tmp_path / "root/privilege-broker").symlink_to(ROOT)
    script = "".join(block for section in (2, 3, 4) for block in _guide_blocks(section))
    script = re.sub(r"/(etc|var/lib|root)/(?=privilege-broker)", rf"{shlex.quote(str(tmp_path))}/\1/", script)
    # An account that is not root cannot give files to the user of the container.
    script, owners = re.subn(r" -o 10001 -g 10001|^chown 10001:10001 .*$", "", script, flags=re.MULTILINE)
    assert owners == 3
    subprocess.run(["bash", "-euc", "umask 077\n" + script], check=True, capture_output=True, timeout=60)

    # The settings and the volumes of the sample unit, which step 5 installs.
    volumes = [volume.split(":") for volume in _unit("Volume")]
    folders = {f"{inside}/": f"{tmp_path}{outside}/" for outside, inside, *_ in volumes}
    [env_file] = _unit("EnvironmentFile")
    lines = (tmp_path / env_file.lstrip("/")).read_text().splitlines()
    for line in _unit("Environment") + lines:
        name, value = line.split("=", 1)
        for mount, folder in folders.items():
            value = value.replace(mount, folder)
        monkeypatch.setenv(name, value)
    return tmp_path


def test_the_service_starts_with_the_files_of_the_guide(host: Path) -> None:
    service = host / "etc/privilege-broker/service"
    secrets = ("lease.pem", "user_ca", "monitoring-token")
    for secret in (*(service / name for name in secrets), host / "etc/privilege-broker/broker.env"):
        assert secret.stat().st_mode & 0o077 == 0
    clients = json.loads(os.environ["PVE_BROKER_MTLS_CLIENTS_JSON"])
    [(identity, address)] = clients.items()
    agent = {IDENTITY: identity, SOURCE: address}
    key = Ed25519PrivateKey.generate().public_key().public_bytes(Encoding.OpenSSH, PublicFormat.OpenSSH).decode()
    [request] = [json.loads(text) for text in re.findall(r"'(\{\"action\".*?\})'", GUIDE)]
    body = request | {"requester": "example-agent", "ssh_public_key": key}
    enrollment_key = os.environ["PVE_BROKER_ENROLLMENT_KEY"]

    app = create_broker_app_from_env()
    with TestClient(app, client=("127.0.0.1", 40000)) as client:
        # The check of "privilege-broker-state ready", with the token of the guide.
        token = load_token(Path(os.environ["PVE_BROKER_MONITORING_TOKEN_FILE"]))
        assert client.get("/ready", headers={"Authorization": f"Bearer {token}"}).status_code == 200
        assert client.post("/v1/broker/requests", json=body, headers=agent).status_code == 201
        enrollment = client.post(
            "/v1/broker/enrollments",
            json={"operator": "Your name"},
            headers={"X-Broker-Enrollment-Key": enrollment_key},
        )
        assert enrollment.status_code == 201
        assert client.get(f"/v1/broker/enroll/{enrollment.json()['enrollment_id']}").status_code == 200

    # The certificate authority key signs, and its public file is the one for the node.
    (host / "request.pub").write_text(key)
    subprocess.run(
        ["ssh-keygen", "-q", "-s", service / "user_ca", "-I", "test", "-n", "test", host / "request.pub"],
        check=True, capture_output=True,
    )
    shown = subprocess.run(
        ["ssh-keygen", "-L", "-f", host / "request-cert.pub"], check=True, capture_output=True, text=True
    ).stdout
    fingerprint = subprocess.run(
        ["ssh-keygen", "-l", "-f", service / "user_ca.pub"], check=True, capture_output=True, text=True
    ).stdout.split()[1]
    assert fingerprint in shown
    assert request["ct_id"] in load_policy(service / "policy.json").grants[request["action"]]


def test_the_certificates_of_the_guide_have_one_purpose_each(host: Path) -> None:
    folder = host / "root/privilege-broker-ca"

    def valid(name: str, *options: str) -> bool:
        command = ["openssl", "verify", "-x509_strict", "-CAfile", "broker-ca.pem", *options, name]
        return subprocess.run(command, cwd=folder, capture_output=True).returncode == 0

    assert valid("agent-cert.pem", "-purpose", "sslclient")
    assert not valid("agent-cert.pem", "-purpose", "sslserver")
    assert valid("server-cert.pem", "-purpose", "sslserver", "-verify_hostname", "broker.example.test")
    assert not valid("server-cert.pem", "-purpose", "sslclient")
    subject = x509.load_pem_x509_certificate((folder / "agent-cert.pem").read_bytes()).subject.rfc4514_string()
    assert f'PVE_BROKER_MTLS_CLIENTS_JSON={{"{subject}":' in GUIDE

    # The renewal runs the second and the third block again and keeps the CA.
    names = ("broker-ca-key.pem", "broker-ca.pem", "server-cert.pem", "agent-cert.pem")
    before = [(folder / name).read_bytes() for name in names]
    for block in _guide_blocks(4)[1:3]:
        subprocess.run(["bash", "-euc", block], cwd=folder, check=True, capture_output=True, timeout=60)
    after = [(folder / name).read_bytes() for name in names]
    assert [old == new for old, new in zip(before, after, strict=True)] == [True, True, False, False]
    assert valid("agent-cert.pem", "-purpose", "sslclient")
    assert valid("server-cert.pem", "-purpose", "sslserver", "-verify_hostname", "broker.example.test")


def test_each_route_has_exactly_one_port(host: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """A new route needs a decision. Without one, the sample refuses it."""
    monkeypatch.setenv("PVE_BROKER_ADMIN_MANAGEMENT_ENABLED", "true")
    app = create_broker_app_from_env()
    with TestClient(app):
        routes = {route.path: route for route in app.routes}
    ports = {path: _ports(re.sub(r"\{\w+\}", "0f0e", path)) for path in routes}
    refused = {path for path, found in ports.items() if not found}
    assert refused == {"/health", "/openapi.json", "/v1/broker/enrollments"}
    assert not {path for path, found in ports.items() if len(found) > 1}
    # An agent route is one that asks for the verified identity, and the public lease key.
    agents = {
        path for path, route in routes.items() if hasattr(route, "dependant")
        and any(d.call.__name__ == "verified_client" for d in route.dependant.dependencies)
    }
    assert {path for path, found in ports.items() if found == {"8443"}} == agents | {"/v1/broker/lease-public-key"}
    for path in ("/ready", "/metrics", "/v1/unifi/work", "/v1/unifi/requests/0f0e/approval"):
        assert _ports(path) == set()


def test_each_clone_of_the_installation_guides_takes_the_release_tag() -> None:
    """The default branch can have samples that do not match the images and the wheels."""
    for guide in (GUIDE, (ROOT / "docs/node-installation.md").read_text()):
        commands = re.findall(r"git clone (?:.*\\\n)*.*", guide)
        clones = [command for command in commands if "mikomiel/privilege-broker" in command]
        assert clones
        for clone in clones:
            assert re.search(r"--branch vX\.Y\.Z\s", clone), clone
    # The move of an old installation has a clone already, and it can follow the default branch.
    assert "git -C /root/privilege-broker checkout --detach vX.Y.Z\n" in "".join(_blocks(MOVE))
    assert not re.search(r"^git .*\bpull\b", GUIDE, re.MULTILINE)


def test_the_guide_and_the_move_install_the_sample_unit_with_its_names() -> None:
    [image], [name] = _unit("Image"), _unit("ContainerName")
    service = f"{UNIT_FILE.stem}.service"
    install = f"/root/privilege-broker/{UNIT_FILE.relative_to(ROOT)} \\\n    -t /etc/containers/systemd/"
    for blocks in (_guide_blocks(5), _blocks(MOVE)):
        script = "".join(blocks)
        assert install in script
        assert f"systemctl daemon-reload\nsystemctl start {service}\n" in script
        assert f"podman exec {name} privilege-broker-state ready\n" in script
    assert f" {image}\n" in "".join(_guide_blocks(1))
    assert f" {image}\n" in "".join(_blocks(MOVE))
    assert set(re.findall(r"systemctl (?:start|restart) (\S+)", "".join(_guide_blocks(6)))) == {service}


def test_the_guide_and_the_sample_unit_name_the_same_directories() -> None:
    hosts = [volume.split(":")[0] for volume in _unit("Volume")]
    [database] = _unit("RequiresMountsFor")
    assert database in hosts
    setup = "".join(_guide_blocks(2))
    for folder in hosts:
        assert re.search(rf"^install -d .* {folder}$", setup, re.MULTILINE)


def test_each_setting_has_one_owner() -> None:
    """A second value in the environment file could differ from the unit without a message."""
    names = [line.split("=", 1)[0] for line in _unit("Environment")]
    assert "PVE_BROKER_DATABASE" in names
    for name in names:
        assert not re.search(rf"^{name}=", GUIDE, re.MULTILINE)
    assert f"sed -i '/^{names[0]}=/d' /etc/privilege-broker/broker.env" in "".join(_blocks(MOVE))


def test_the_move_sets_the_token_of_a_new_installation() -> None:
    [setting] = re.findall(r"^PVE_BROKER_MONITORING_TOKEN_FILE=\S+$", GUIDE, re.MULTILINE)
    move = "".join(_blocks(MOVE))
    assert f"printf '\\n{setting}\\n' >> /etc/privilege-broker/broker.env" in move
    for line in "".join(_guide_blocks(2)).splitlines():
        if line.endswith("/monitoring-token"):
            assert line in move


def test_the_guide_starts_only_the_proxy_with_podman_run() -> None:
    commands = re.findall(r"^podman run (?:.*\\\n)*.*$", GUIDE, re.MULTILINE)
    assert len(commands) == 2  # nginx, and Caddy in its place
    assert all("--name privilege-broker-proxy " in command for command in commands)
