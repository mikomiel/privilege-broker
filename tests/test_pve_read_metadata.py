"""The R0 reads against a synthetic PVE API with TLS on loopback."""

from __future__ import annotations

import contextlib
import itertools
import json
import os
import socket
import ssl
import threading
import time
import traceback
import tracemalloc
from dataclasses import replace
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import pytest
from test_mcp_server import _certificate

from privilege_broker.pve.common import load_policy
from privilege_broker.pve.read_client import _MAX_BODY_BYTES, PveReadClient, ReadPath, _DeadlineSocket
from privilege_broker.pve.read_metadata import read_metadata
from privilege_broker.pve.read_policy import ReadError, ReadRequest

# This policy denies the container 7099 and the virtual machine 8099.
POLICY = load_policy(Path(__file__).parents[1] / "examples" / "pve-policy-v3.json")
NODE = "pve-a.example.test"
TOKEN = "reader@pve!lane=00000000-0000-4000-8000-000000000000"
MARK = "FORBIDDEN-VALUE"
FREE = dict.fromkeys(["description", "notes", "hookscript", "cipassword", "sshkeys", "env", "config", "new-key"], MARK)
BASE = f"/api2/json/nodes/{NODE}"
SIZES = {"total": 9, "used": 4, "free": 5}
USE = {"uptime": 60, "cpus": 2, "cpu": 0.25, "maxmem": 1024, "mem": 512, "maxdisk": 4096, "disk": 0}
CT = {"name": "web", "status": "running", "tags": "a;b", "lock": "backup", **USE}
VM = {"name": "db", "status": "stopped"}
STORE = {"type": "dir", "content": "iso,backup", "total": 9, "used": 4, "avail": 5}
VOLUME = "store-a:backup/vzdump-lxc-7001-2026_01_01-00_00_00.tar.zst"
DENIED_VOLUME = VOLUME.replace("7001", "7099")
PBS_VOLUME = "store-a:backup/vm/8001/2026-01-01T00:00:00Z"
TASK = {"upid": f"UPID:{NODE}:{MARK}:", "user": f"{MARK}@pve!{MARK}", "node": NODE, "pid": 5, "pstart": 6}
REPLIES = {
    f"{BASE}/status": {
        "uptime": 60, "cpu": 0, "loadavg": ["0.10", "0.20", "1.00"], "memory": {**SIZES, **FREE}, "swap": SIZES,
        "rootfs": {**SIZES, "avail": 5}, "cpuinfo": {"sockets": 1, "cores": 4, "cpus": 8, "flags": MARK},
        "pveversion": "pve-manager/9.0.0", **FREE,
    },
    f"{BASE}/lxc": [{"vmid": "7001", **CT, **FREE}, {"vmid": "7099", **CT}, {"vmid": 7099, "status": 5}],
    f"{BASE}/qemu": [{"vmid": 8001, **VM, **FREE}, {"vmid": 8099, **VM}, {"vmid": "8099", **VM}],
    "/api2/json/cluster/resources?type=vm": [
        {"vmid": 7099, "type": "lxc", "node": NODE}, {"vmid": 8099, "type": "qemu", "node": NODE},
        {"vmid": 8001, "type": "qemu", "node": NODE}, {"vmid": 7001, "type": "lxc", "node": NODE, **FREE},
    ],
    f"{BASE}/lxc/7001/status/current": {"vmid": 7001, **CT, **FREE},
    f"{BASE}/qemu/8001/status/current": {"vmid": 8001, **VM, "running-qemu": MARK, **FREE},
    f"{BASE}/lxc/7001/config?current=1": {
        "digest": MARK, "arch": "amd64", "cores": 2, "cpulimit": "1.5", "memory": "512", "swap": 0, "onboot": 1,
        "ostype": "debian", "unprivileged": 1, "protection": 0, "tags": "a;b", "hostname": "web",
        "lxc": [["lxc.environment", MARK]], "net0": MARK, "rootfs": MARK, "mp0": MARK, "features": MARK, **FREE,
    },
    f"{BASE}/qemu/8001/config?current=1": {
        "digest": MARK, "name": "db", "sockets": 1, "cores": 4, "memory": "current=2048", "balloon": 0, "numa": 0,
        "ostype": "l26", "bios": "ovmf",
        **dict.fromkeys(["args", "ciuser", "cicustom", "ipconfig0", "smbios1", "vmgenid", "scsi0", "net0"], MARK),
        **FREE,
    },
    f"{BASE}/lxc/7001/snapshot": [
        {"name": "first", "snaptime": 10, **FREE}, {"name": "second", "snaptime": "20", "parent": "first", **FREE},
        {"name": "current", "parent": "second", "digest": MARK, "running": 1, **FREE},
    ],
    f"{BASE}/qemu/8001/snapshot": [{"name": "with-ram", "snaptime": 10, "vmstate": 1, **FREE}, {"name": "current"}],
    f"{BASE}/tasks?source=all&limit=500": [
        {**TASK, "type": "vzdump", "id": "7001", "starttime": 30},
        {**TASK, "type": "vzstart", "id": "7001", "starttime": 10, "endtime": 11, "status": "OK"},
        {**TASK, "type": "qmstart", "id": "8001", "starttime": 40, "endtime": 41, "status": f"'{MARK}' failed"},
        {**TASK, "type": "vzdump", "id": "8001", "starttime": 20, "endtime": 21, "status": "WARNINGS: 2"},
        {**TASK, "type": "vzstop", "id": "7001", "starttime": 5, "endtime": 6},
        # Denied, also when the type does not show the kind or another member is wrong.
        {**TASK, "type": "vzstart", "id": "7099", "starttime": 50},
        {**TASK, "type": "vzdump", "id": "8099", "starttime": 50},
        {"id": "7099", "starttime": MARK},
        # No target: a backup of more than one guest can include a denied one.
        *({**TASK, "type": "vzdump", **target, "starttime": 50} for target in ({"id": ""}, {"id": None}, {})),
        # The target is not proved to be a permitted guest.
        *({**TASK, "type": "imgdel", "id": name, "starttime": 50} for name in ("7099@store-a", "07099", "ct:7099")),
    ],
    f"{BASE}/storage": [
        {"storage": "store-a", **STORE, "active": 1, "enabled": 1, "shared": 0, **FREE},
        {"storage": "store-b", **STORE, "active": 0, "enabled": 1, "shared": 1},
        {"storage": "store-c", **STORE, "content": "images", "active": 1, "enabled": 1, "shared": 1},
    ],
    f"{BASE}/storage/store-a/content?content=backup": [
        {"volid": VOLUME, "vmid": "7001", "subtype": "lxc", "ctime": 1, "size": 2, "format": "tar.zst", "protected": 1,
         "verification": {"state": "ok", "upid": MARK}, **FREE},
        {"volid": PBS_VOLUME, "vmid": 8001, "subtype": "qemu"},
        {"volid": DENIED_VOLUME, "vmid": 7099, "subtype": "lxc"},
        {"volid": DENIED_VOLUME, "vmid": "7099", "subtype": "lxc"},
        {"volid": "store-a:backup/vm/8099/2026-01-01T00:00:00Z", "vmid": "8099", "subtype": "qemu"},
        {"volid": "store-a:backup/free-name-7099.tar"},
        # The name and the other members do not agree, or the name has another form.
        {"volid": "store-a:backup/old-2026-copy-vzdump-lxc-7099-2026_01_01-00_00_00.tar.zst", "vmid": "2026",
         "subtype": "unknown", "size": 5},
        {"volid": DENIED_VOLUME, "vmid": 7001, "subtype": "lxc"},
        {"volid": "store-a:backup/ct/7099/2026-01-01T00:00:00Z", "vmid": 7001, "subtype": "lxc"},
        {"volid": VOLUME.replace(".tar", "-vzdump-lxc-7099.tar"), "vmid": 7001, "subtype": "lxc"},
        {"volid": VOLUME + "-vzdump-lxc-7099.tar.zst", "vmid": 7001, "subtype": "lxc"},
        {"volid": VOLUME.replace("store-a:", "store-b:"), "vmid": 7001, "subtype": "lxc"},
        {"volid": VOLUME, "vmid": 7099, "subtype": "lxc"},
        {"volid": VOLUME, "vmid": 7001, "subtype": "qemu"},
        {"volid": VOLUME, "vmid": 7001},
    ],
}  # fmt: skip
NODE_STATUS = ReadRequest("node.status", "node", NODE)
GUESTS = ReadRequest("guest.list", "node", NODE)
CONFIG = ReadRequest("guest.config", "ct", 7001)
SNAPSHOTS = ReadRequest("guest.snapshots", "ct", 7001)
TASKS = ReadRequest("task.list", "node", NODE)


class _Handler(BaseHTTPRequestHandler):
    def do_GET(self) -> None:
        self.server.seen.append((self.path, self.headers["Authorization"]))
        raw = self.server.raw
        if raw is None:
            body = json.dumps({"data": self.server.replies[self.path]}).encode()
            raw = b"HTTP/1.1 200 OK\r\nContent-Length: %d\r\n\r\n%s" % (len(body), body)
        try:
            for part in [raw] if isinstance(raw, bytes) else raw:
                self.wfile.write(part)
        except OSError:
            pass  # The client closed the connection.
        self.close_connection = True

    def log_message(self, *args: object) -> None:
        pass


@pytest.fixture
def server(tmp_path):
    authority = _certificate(tmp_path, "ca")
    _certificate(tmp_path, "server", authority)  # Its only name is the address 127.0.0.1.
    _certificate(tmp_path, "other-ca")
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    context.load_cert_chain(tmp_path / "server.pem", tmp_path / "server.key")
    (tmp_path / "token").write_text(TOKEN + "\n")
    (tmp_path / "token").chmod(0o600)
    with ThreadingHTTPServer(("127.0.0.1", 0), _Handler) as found:
        # The handshake then occurs in the thread of the connection.
        found.socket = context.wrap_socket(found.socket, server_side=True, do_handshake_on_connect=False)
        found.handle_error = lambda *args: None
        found.replies, found.raw, found.seen = dict(REPLIES), None, []
        found.client = PveReadClient("127.0.0.1", found.server_port, str(tmp_path / "ca.pem"), str(tmp_path / "token"))
        thread = threading.Thread(target=found.serve_forever, kwargs={"poll_interval": 0.01})
        thread.start()
        yield found
        found.shutdown()
        thread.join()


def _unavailable(client, request=NODE_STATUS, policy=POLICY) -> None:
    with pytest.raises(ReadError) as caught:
        read_metadata(policy, request, client)
    error = caught.value
    assert error.args == (error.code,) == ("PVE_READ_UNAVAILABLE",)
    # No linked exception can carry the token or remote text to a log.
    assert error.__cause__ is None and error.__context__ is None
    text = "".join(traceback.format_exception(error)) + repr(client)
    assert TOKEN not in text and TOKEN.split("=")[1] not in text and MARK not in text


SHOWN_STORE = {**STORE, "active": True, "enabled": True, "shared": False}
SHOWN_BACKUP = {
    "storage": "store-a", "vmid": 7001, "kind": "ct", "volid": VOLUME, "ctime": 1, "size": 2, "format": "tar.zst",
    "protected": True, "verification": {"state": "ok"},
}  # fmt: skip


@pytest.mark.parametrize(
    ("action", "kind", "target", "data"),
    [
        ("node.status", "node", NODE, {
            "uptime": 60, "cpu": 0, "loadavg": [0.1, 0.2, 1.0], "memory": SIZES, "swap": SIZES,
            "rootfs": {**SIZES, "avail": 5}, "cpuinfo": {"sockets": 1, "cores": 4, "cpus": 8},
            "pveversion": "pve-manager/9.0.0",
        }),
        ("guest.list", "node", NODE, {
            "guests": [{"vmid": 7001, "kind": "ct", **CT}, {"vmid": 8001, "kind": "vm", **VM}],
        }),
        ("guest.status", "ct", 7001, CT),
        ("guest.status", "vm", 8001, VM),
        ("guest.config", "ct", 7001, {
            "arch": "amd64", "cores": 2, "cpulimit": 1.5, "memory": 512, "swap": 0, "onboot": True,
            "ostype": "debian", "unprivileged": True, "protection": False, "tags": "a;b", "hostname": "web",
        }),
        ("guest.config", "vm", 8001, {
            "name": "db", "sockets": 1, "cores": 4, "memory": 2048, "balloon": 0, "numa": False, "ostype": "l26",
            "bios": "ovmf",
        }),
        ("guest.snapshots", "ct", 7001, {"snapshots": [
            {"name": "first", "snaptime": 10}, {"name": "second", "snaptime": 20, "parent": "first"},
        ]}),
        ("guest.snapshots", "vm", 8001, {"snapshots": [{"name": "with-ram", "snaptime": 10}]}),
        ("task.list", "node", NODE, {"tasks": [
            {"vmid": 8001, "type": "qmstart", "starttime": 40, "endtime": 41, "status": "failed"},
            {"vmid": 7001, "type": "vzdump", "starttime": 30, "status": "running"},
            {"vmid": 8001, "type": "vzdump", "starttime": 20, "endtime": 21, "status": "warnings"},
            {"vmid": 7001, "type": "vzstart", "starttime": 10, "endtime": 11, "status": "ok"},
            {"vmid": 7001, "type": "vzstop", "starttime": 5, "endtime": 6, "status": "unknown"},
        ]}),
        ("storage.list", "node", NODE, {"storages": [
            {"storage": "store-a", **SHOWN_STORE},
            {"storage": "store-b", **SHOWN_STORE, "active": False, "shared": True},
            {"storage": "store-c", **SHOWN_STORE, "content": "images", "shared": True},
        ]}),
        ("backup.list", "node", NODE, {
            "backups": [SHOWN_BACKUP, {"storage": "store-a", "vmid": 8001, "kind": "vm", "volid": PBS_VOLUME}],
            "unread_storages": ["store-b"],
        }),
    ],
)  # fmt: skip
def test_each_action_gives_only_the_named_members(server, action, kind, target, data) -> None:
    envelope = read_metadata(POLICY, ReadRequest(action, kind, target), server.client)
    assert envelope["data"] == data
    assert (envelope["node"], envelope["risk_tier"], envelope["target_id"]) == (NODE, "R0", target)
    assert not envelope["truncated"] and envelope["omitted_lines"] == envelope["omitted_bytes"] == 0
    assert {token for _, token in server.seen} == {f"PVEAPIToken={TOKEN}"}


@pytest.mark.parametrize(
    ("request_", "path", "data"),
    [
        (NODE_STATUS, "/status", []),
        (NODE_STATUS, "/status", {}),
        (NODE_STATUS, "/status", {"uptime": True}),
        (NODE_STATUS, "/status", {"uptime": -1}),
        (NODE_STATUS, "/status", {"uptime": 1, "cpu": float("inf")}),
        (NODE_STATUS, "/status", {"uptime": 1, "loadavg": ["1"]}),
        (NODE_STATUS, "/status", {"uptime": 1, "memory": MARK}),
        (GUESTS, "/lxc", {}),
        (GUESTS, "/lxc", [MARK]),
        (GUESTS, "/lxc", [{"status": "running"}]),
        (GUESTS, "/lxc", [{"vmid": "07099", "status": "running"}]),
        (GUESTS, "/lxc", [{"vmid": 7001, "status": "running", "name": {"x": MARK}}]),
        (CONFIG, "/lxc/7001/config?current=1", []),
        (CONFIG, "/lxc/7001/config?current=1", {"cores": 1}),
        (CONFIG, "/lxc/7001/config?current=1", {"digest": "x", "cores": MARK}),
        (CONFIG, "/lxc/7001/config?current=1", {"digest": "x", "onboot": 2}),
        (SNAPSHOTS, "/lxc/7001/snapshot", {}),
        (SNAPSHOTS, "/lxc/7001/snapshot", [{"snaptime": 1}]),
        (SNAPSHOTS, "/lxc/7001/snapshot", [{"name": "a", "snaptime": MARK}]),
        (TASKS, "/tasks?source=all&limit=500", {}),
        (TASKS, "/tasks?source=all&limit=500", [{"type": "vzstart", "id": 7001, "starttime": 1}]),
        (TASKS, "/tasks?source=all&limit=500", [{"type": "vzstart", "id": "7001"}]),
        (TASKS, "/tasks?source=all&limit=500", [
            {"type": "vzstart", "id": "7001", "starttime": 1, "endtime": 2, "status": [MARK]},
        ]),
        (TASKS, "/tasks?source=all&limit=500", [
            {"type": "vzstart", "id": "7001", "starttime": 1, "endtime": 2, "status": None},
        ]),
        (ReadRequest("storage.list", "node", NODE), "/storage", [{"storage": "a", "content": "", "active": 2}]),
        (ReadRequest("backup.list", "node", NODE), "/storage", [
            {"storage": "../../lxc", "content": "backup", "active": 1, "enabled": 1},
        ]),
    ],
)  # fmt: skip
def test_a_wrong_type_makes_the_read_unavailable(server, request_, path, data) -> None:
    server.replies[BASE + path] = data
    _unavailable(server.client, request_)


def test_a_refused_read_sends_nothing(server) -> None:
    targets = [("guest.status", "ct", 0), ("guest.status", "node", NODE)]
    targets += [("guest.config", "ct", 0), ("guest.snapshots", "node", NODE), ("task.list", "ct", 7001)]
    targets += [("ct.logs", "ct", 7001), ("ct.logs", "ct", 7099)]
    targets += [("guest.list", "node", name) for name in ("..", "a/b", "a%2fb", "a\nb", "a\n", "")]
    for target in targets:
        with pytest.raises(ReadError, match="^PVE_READ_REFUSED$"):
            read_metadata(POLICY, ReadRequest(*target), server.client)
    assert server.seen == []


def test_the_client_refuses_other_paths_and_parameters(server) -> None:
    calls = [(ReadPath.BACKUPS, {"node": NODE, "storage": f"a{bad}"}) for bad in ("/..", "%2e", "\n", "?x=1", "#")]
    calls += [(ReadPath.BACKUPS, {"node": NODE, "storage": ".."}), (ReadPath.NODE_CTS, {"node": "../x"})]
    calls += [(ReadPath.CT_STATUS, {"node": NODE, "guest": guest}) for guest in ("7001", True, 0, "..")]
    calls += [("/access/users", {}), (ReadPath.CLUSTER_GUESTS, {"other": "x"})]
    for path, parameters in calls:
        with pytest.raises(ReadError, match="^PVE_READ_UNAVAILABLE$"):
            server.client.get(path, deadline=time.monotonic() + 5, **parameters)
    assert server.seen == []


@pytest.mark.parametrize("action", ["guest.status", "guest.config", "guest.snapshots"])
def test_a_denied_guest_and_an_unknown_guest_give_the_same_result(server, action) -> None:
    def results() -> list:
        found = []
        # Denied, denied, not in the cluster, and in the cluster but of the other kind.
        for kind, guest in (("ct", 7099), ("vm", 8099), ("ct", 7500), ("vm", 7001)):
            server.seen.clear()
            with pytest.raises(ReadError) as caught:
                read_metadata(POLICY, ReadRequest(action, kind, guest), server.client)
            error = caught.value
            found.append((type(error), error.args, vars(error), error.__cause__, error.__context__, list(server.seen)))
        return found

    path = "/api2/json/cluster/resources?type=vm"
    # The policy, and not the cluster, must hide a denied guest.
    assert {7099, 8099} <= {row["vmid"] for row in server.replies[path]}
    refused = results()
    assert refused[0][:5] == (ReadError, ("PVE_READ_REFUSED",), {"code": "PVE_READ_REFUSED"}, None, None)
    assert len(refused[0][5]) == 1 and refused == refused[:1] * 4
    # Also a wrong row of a denied guest, or no reply, gives the same result and the same call for each of them.
    rows = server.replies[path]
    for wrong in ({"vmid": 7099, "node": NODE}, {"vmid": 7099, "type": 1}, {"type": "lxc", "node": NODE}, None):
        server.replies[path] = wrong and [wrong, *rows]
        failed = results()
        assert failed[0][1] == ("PVE_READ_UNAVAILABLE",) and failed == failed[:1] * 4


@pytest.mark.parametrize(
    "member", [{}, {"format": "x" * 70}, {"verification": {"state": "x" * 70}}], ids=["names", "format", "state"]
)
def test_a_backup_list_above_its_cap_stops_the_collection(server, member) -> None:
    names = [f"store-{number}" for number in range(40)]
    server.replies[f"{BASE}/storage"] = [{"storage": name, **STORE, "active": 1, "enabled": 1} for name in names]
    for name in names:
        row = {"volid": VOLUME.replace("store-a", name), "vmid": 7001, "subtype": "lxc", **member}
        server.replies[f"{BASE}/storage/{name}/content?content=backup"] = [row] * 4
    # Eight rows with only names are above this cap, and five rows with a long member.
    policy = replace(POLICY, limits={**POLICY.limits, "max_inventory_bytes": 900})
    with pytest.raises(ReadError, match="^PVE_READ_TRUNCATED$"):
        read_metadata(policy, ReadRequest("backup.list", "node", NODE), server.client)
    assert len(server.seen) == 3  # The storages, and only the first two of them.


def test_the_task_list_has_a_fixed_length_and_denied_tasks_take_no_place_in_it(server) -> None:
    rows = [{"type": "vzstart", "id": "7001", "starttime": number} for number in range(150)]
    denied = [{"type": "vzstart", "id": "7099", "starttime": 1000}] * 200
    server.replies[f"{BASE}/tasks?source=all&limit=500"] = denied + rows
    tasks = read_metadata(POLICY, TASKS, server.client)["data"]["tasks"]
    assert [task["starttime"] for task in tasks] == list(range(149, 49, -1))


@pytest.mark.parametrize("wrong", [{"vmid": 7099}, {}], ids=["other", "missing"])
def test_the_status_of_another_guest_is_not_shown(server, wrong) -> None:
    server.replies[f"{BASE}/lxc/7001/status/current"] = {**CT, **wrong}
    _unavailable(server.client, ReadRequest("guest.status", "ct", 7001))


def test_a_failure_for_a_permitted_guest_stays_unavailable(server) -> None:
    del server.replies[f"{BASE}/lxc/7001/status/current"]
    _unavailable(server.client, ReadRequest("guest.status", "ct", 7001))
    server.replies["/api2/json/cluster/resources?type=vm"] = [{"vmid": MARK}]
    _unavailable(server.client, ReadRequest("guest.status", "ct", 7500))


OK = b"HTTP/1.1 200 OK\r\n"
CHUNKED = OK + b"Transfer-Encoding: chunked\r\n\r\n"
GOOD = b'{"data": {"uptime": 1}}'
PADDING = b" " * _MAX_BODY_BYTES


@pytest.mark.parametrize(
    "raw",
    [
        b"HTTP/1.1 302 Found\r\nLocation: /api2/json/version\r\nContent-Length: 0\r\n\r\n",
        b"HTTP/1.1 500 " + MARK.encode() + b"\r\n\r\n" + GOOD,
        OK + b"Content-Length: %d\r\n\r\n" % (_MAX_BODY_BYTES + 1),
        OK + b"\r\n" + GOOD + PADDING,
        OK + b"Transfer-Encoding: chunked\r\n\r\n%x\r\n%s\r\n0\r\n\r\n" % (len(GOOD + PADDING), GOOD + PADDING),
        OK + b"Content-Length: 100\r\n\r\n" + GOOD,
        OK + b"\r\n" + MARK.encode(),
        OK + b"\r\n" + b"[" * 200_000,
        OK + b'\r\n{"data": {"uptime": 1}, "data": {"uptime": 2}}',
        OK + b'\r\n{"errors": {}}',
        MARK.encode(),
        CHUNKED + b"-8000000000000001\r\n" + GOOD,
        CHUNKED + b"f" * 40 + b"\r\n" + GOOD,
        OK + b'\r\n{"data": {"uptime": ' + b"9" * 5000 + b"}}",
        OK + b'\r\n{"data": ' + b"[" * 200_000 + b"]" * 200_000 + b"}",
        OK + b'\r\n{"data": {"uptime": 1, "pveversion": "\xff"}}',
    ],
    ids=[
        "redirect", "status", "declared", "undeclared", "chunked", "short", "text", "deep", "twice", "none", "http",
        "negative-chunk", "large-chunk", "long-number", "deep-closed", "utf-8",
    ],
)  # fmt: skip
def test_an_unusable_reply_is_unavailable(server, raw) -> None:
    server.raw = OK + b"\r\n" + GOOD
    assert read_metadata(POLICY, NODE_STATUS, server.client)["data"] == {"uptime": 1}
    server.raw = raw
    _unavailable(server.client)
    assert len(server.seen) == 2


def test_an_unknown_error_while_the_client_reads_the_reply_is_unavailable(server, monkeypatch) -> None:
    def fail(*args, **kwargs):
        raise LookupError(MARK)

    monkeypatch.setattr("privilege_broker.pve.read_client.json.loads", fail)
    _unavailable(server.client)
    assert len(server.seen) == 1


def test_an_error_of_the_own_code_before_the_call_stays_visible(server) -> None:
    with pytest.raises(TypeError):
        server.client.get(ReadPath.NODE_STATUS, deadline=None, node=NODE)
    with pytest.raises(TypeError):
        replace(server.client, ca_path=None).get(ReadPath.NODE_STATUS, deadline=time.monotonic() + 5, node=NODE)
    assert server.seen == []


@pytest.mark.parametrize(
    ("start", "part"),
    [
        (OK + b"Transfer-Encoding: chunked\r\n\r\n-1\r\n", b" " * 16384),
        (OK, b"X-Long: " + b"a" * 60_000 + b"\r\n"),
        (b"", b"HTTP/1.1 100 Continue\r\n" + b"X-Long: a\r\n" * 50 + b"\r\n"),
    ],
    ids=["negative-chunk", "headers", "interim-replies"],
)
def test_the_client_stops_an_endless_reply_after_a_fixed_number_of_bytes(server, monkeypatch, start, part) -> None:
    counts = []
    receive = ssl.SSLSocket.recv_into

    def counted(self, *args):
        count = receive(self, *args)
        if isinstance(self, _DeadlineSocket):
            counts.append(count)
        return count

    monkeypatch.setattr(ssl.SSLSocket, "recv_into", counted)
    server.raw = itertools.chain([start], itertools.repeat(part))
    _unavailable(server.client, policy=replace(POLICY, limits={**POLICY.limits, "read_timeout_seconds": 5}))
    # Some versions of http.client stop earlier, because they limit the number of interim replies.
    assert 0 < sum(counts) < 1.5 * _MAX_BODY_BYTES


@pytest.mark.parametrize("start", [b"", OK + b"\r\n"], ids=["headers", "body"])
def test_the_time_limit_covers_a_reply_of_single_bytes(server, start) -> None:
    sent = []

    def slow():
        yield start
        for _ in range(100):
            time.sleep(0.05)
            sent.append(1)
            yield b" "

    server.raw = slow()
    started = time.monotonic()
    _unavailable(server.client, policy=replace(POLICY, limits={**POLICY.limits, "read_timeout_seconds": 1}))
    assert 0.9 < time.monotonic() - started < 3
    assert len(sent) > 5


def test_a_large_chunk_size_reserves_no_memory_for_it(server) -> None:
    server.raw = [CHUNKED + b"40000000\r\n" + b" " * 1000]  # Declares 1 GiB.
    tracemalloc.start()
    try:
        _unavailable(server.client)
        peak = tracemalloc.get_traced_memory()[1]
    finally:
        tracemalloc.stop()
    assert peak < 4 * _MAX_BODY_BYTES


def test_the_time_limit_covers_a_slow_handshake(server) -> None:
    sent = []

    def drip(listener) -> None:
        connection, _ = listener.accept()
        with connection, contextlib.suppress(OSError):
            connection.sendall(b"\x16\x03\x03\x40\x00")  # The start of a handshake record of 16 KiB.
            for _ in range(100):
                time.sleep(0.05)
                connection.sendall(b"\x02")
                sent.append(1)

    with socket.create_server(("127.0.0.1", 0)) as listener:
        thread = threading.Thread(target=drip, args=(listener,))
        thread.start()
        started = time.monotonic()
        client = replace(server.client, port=listener.getsockname()[1])
        _unavailable(client, policy=replace(POLICY, limits={**POLICY.limits, "read_timeout_seconds": 1}))
        assert 0.9 < time.monotonic() - started < 3
        thread.join()
    assert len(sent) > 5


def test_the_server_must_have_the_name_and_the_authority(server, tmp_path) -> None:
    _unavailable(replace(server.client, host="localhost"))
    for ca_path in ("other-ca.pem", "missing.pem"):
        _unavailable(replace(server.client, ca_path=str(tmp_path / ca_path)))
    _unavailable(replace(server.client, ca_path=""))
    assert server.seen == []


def test_a_proxy_in_the_environment_has_no_effect(server, monkeypatch) -> None:
    for name in ("HTTPS_PROXY", "https_proxy", "ALL_PROXY", "all_proxy"):
        monkeypatch.setenv(name, "http://127.0.0.1:1")
    monkeypatch.delenv("NO_PROXY", raising=False)
    monkeypatch.delenv("no_proxy", raising=False)
    assert read_metadata(POLICY, NODE_STATUS, server.client)["data"]["uptime"] == 60


def test_a_token_file_of_a_secret_manager_is_read_for_each_call(server, tmp_path) -> None:
    for name, text in (("first", TOKEN + "\r\n"), ("second", TOKEN.replace("=", "=f") + "\n")):
        (tmp_path / name).write_text(text, newline="")
        (tmp_path / name).chmod(0o400)
    client = replace(server.client, token_path=str(tmp_path / "linked"))
    for name in ("first", "second"):
        (tmp_path / "linked").unlink(missing_ok=True)
        (tmp_path / "linked").symlink_to(name)
        assert client.token() == (tmp_path / name).read_text().strip()
        assert read_metadata(POLICY, NODE_STATUS, client)["data"]["uptime"] == 60


def test_the_token_file_must_be_private(server, tmp_path, monkeypatch) -> None:
    (tmp_path / "link").symlink_to(tmp_path / "open")
    for name, text, mode in (("open", TOKEN, 0o644), ("lines", f"{TOKEN}\nX-Other: 1", 0o600), ("empty", "", 0o600)):
        (tmp_path / name).write_text(text)
        (tmp_path / name).chmod(mode)
    for name in ("link", "missing", "open", "lines", "empty", "."):
        _unavailable(replace(server.client, token_path=str(tmp_path / name)))
    other = os.geteuid() + 1
    monkeypatch.setattr(os, "geteuid", lambda: other)
    _unavailable(server.client)  # The file of another account.
    assert server.seen == []
