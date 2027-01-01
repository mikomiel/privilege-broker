"""The R0 reads: structural metadata from the PVE API, only the members that are named here.

An unknown member is dropped. A known member with a wrong type makes the read unavailable.
For a read of one guest, a denied guest and a guest that is not in the cluster cause the same network call and
give the same result, also during a failure of PVE. So a caller cannot find the denied guests.
"""

from __future__ import annotations

import json
import math
import re
import time
from collections.abc import Callable, Mapping
from functools import partial
from typing import Any

from .common import Policy
from .read_client import PveReadClient, ReadPath
from .read_envelope import _limit, _size, build_envelope
from .read_policy import METADATA_ACTIONS, ReadCode, ReadError, ReadRequest, authorize_read

#: Gets one path before the time limit of the complete read.
_Get = Callable[..., Any]
_INTEGER = re.compile(r"0|[1-9][0-9]{0,18}")
_NUMBER = re.compile(r"[0-9]{1,18}(?:\.[0-9]{1,18})?")
_KINDS = {"lxc": "ct", "qemu": "vm"}
_GUEST_ID = re.compile(r"[1-9][0-9]{2,8}")
#: The largest number of tasks in a reply.
_MAX_TASKS = 100
#: The names that PVE itself gives to a backup: of an archive file, and of a snapshot on a backup server.
_VOLUME = re.compile(
    r"backup/(?:vzdump-(?P<subtype>lxc|qemu)-(?P<file_id>[1-9][0-9]{2,8})-[0-9]{4}(?:_[0-9]{2}){2}-[0-9]{2}(?:_[0-9]{2}){2}"
    r"\.(?:tgz|(?:tar|vma)(?:\.[a-z0-9]{1,4})?)"
    r"|(?P<kind>ct|vm)/(?P<snapshot_id>[1-9][0-9]{2,8})/[0-9]{4}(?:-[0-9]{2}){2}T[0-9]{2}(?::[0-9]{2}){2}Z)"
)


def _unavailable() -> ReadError:
    return ReadError(ReadCode.UNAVAILABLE)


def _text(value: Any) -> str:
    if not isinstance(value, str):
        raise _unavailable()
    return value


def _integer(value: Any) -> int:
    # PVE sends some numbers, also guest IDs, as text. A bool is an int in Python, but not here.
    if isinstance(value, str) and _INTEGER.fullmatch(value):
        value = int(value)
    if type(value) is not int or not 0 <= value < 2**63:
        raise _unavailable()
    return value


def _number(value: Any) -> int | float:
    if isinstance(value, str) and _NUMBER.fullmatch(value):
        value = float(value)
    if type(value) is float and math.isfinite(value) and value >= 0:
        return value
    return _integer(value)


def _flag(value: Any) -> bool:
    number = int(value) if isinstance(value, bool) else _integer(value)
    if number > 1:
        raise _unavailable()
    return number == 1


def _rows(value: Any) -> list[dict[str, Any]]:
    if not isinstance(value, list) or not all(isinstance(row, dict) for row in value):
        raise _unavailable()
    return value


def _members(fields: Mapping[str, Callable[[Any], Any]], value: Any, required: tuple[str, ...] = ()) -> dict[str, Any]:
    if not isinstance(value, dict) or not all(name in value for name in required):
        raise _unavailable()
    return {name: check(value[name]) for name, check in fields.items() if name in value}


def _load(value: Any) -> list[int | float]:
    if not isinstance(value, list) or len(value) != 3:
        raise _unavailable()
    return [_number(item) for item in value]


_SPACE = {"total": _integer, "used": _integer, "free": _integer}
_NODE = {
    "uptime": _integer,
    "cpu": _number,
    "loadavg": _load,
    "cpuinfo": partial(_members, {"sockets": _integer, "cores": _integer, "cpus": _integer}),
    "memory": partial(_members, _SPACE),
    "swap": partial(_members, _SPACE),
    "rootfs": partial(_members, {**_SPACE, "avail": _integer}),
    "pveversion": _text,
}
_GUEST = {
    **dict.fromkeys(("name", "status", "tags", "lock"), _text),
    **dict.fromkeys(("cpus", "cpu"), _number),
    **dict.fromkeys(("uptime", "maxmem", "mem", "maxdisk", "disk"), _integer),
}
_STORAGE = {
    **dict.fromkeys(("storage", "type", "content"), _text),
    **dict.fromkeys(("active", "enabled", "shared"), _flag),
    **dict.fromkeys(("total", "used", "avail"), _integer),
}
_BACKUP = {
    **dict.fromkeys(("volid", "format"), _text),
    **dict.fromkeys(("ctime", "size"), _integer),
    "protected": _flag,
    "verification": partial(_members, {"state": _text}),
}


def _vm_memory(value: Any) -> int:
    # The schema of a VM also permits the long form of the same number.
    return _integer(value.removeprefix("current=") if isinstance(value, str) else value)


# Only the size of a guest and its switches. Left out, for example: text of a person, volumes, networks, hardware
# with its own syntax, and the digest, which covers the complete file and so also its secrets.
_CONFIG = {
    **dict.fromkeys(("arch", "ostype", "lock", "tags"), _text),
    **dict.fromkeys(("cores", "memory", "cpuunits"), _integer),
    "cpulimit": _number,
    **dict.fromkeys(("onboot", "protection", "template"), _flag),
}
_CONFIGS = {
    "ct": {**_CONFIG, "hostname": _text, "swap": _integer, "unprivileged": _flag},
    "vm": {
        **_CONFIG,
        **dict.fromkeys(("name", "bios"), _text),
        **dict.fromkeys(("sockets", "vcpus", "balloon"), _integer),
        "memory": _vm_memory,
        "numa": _flag,
    },
}
_SNAPSHOT = {"name": _text, "snaptime": _integer, "parent": _text}
_TASK = {"type": _text, "starttime": _integer, "endtime": _integer}


def _node_status(policy: Policy, request: ReadRequest, get: _Get) -> tuple[str, dict[str, Any]]:
    node = str(request.target_id)
    return node, _members(_NODE, get(ReadPath.NODE_STATUS, node=node), ("uptime",))


def _guest_list(policy: Policy, request: ReadRequest, get: _Get) -> tuple[str, dict[str, Any]]:
    node = str(request.target_id)
    guests = []
    for kind, path in (("ct", ReadPath.NODE_CTS), ("vm", ReadPath.NODE_VMS)):
        for row in _rows(get(path, node=node)):
            guest = _integer(row.get("vmid"))
            # Before the other checks: a denied guest must have no effect on the reply.
            if not policy.is_denied(kind, guest):
                guests.append({"vmid": guest, "kind": kind, **_members(_GUEST, row, ("status",))})
    return node, {"guests": guests}


def _guest_node(policy: Policy, request: ReadRequest, get: _Get) -> str:
    """Return the node of the guest. Each read of one guest must start here, before a call that names the guest."""
    kind, guest = request.target_kind, request.target_id
    # The request does not name the node, so the cluster must say where the guest is.
    for row in _rows(get(ReadPath.CLUSTER_GUESTS)):
        # Check both members of each row, so that a wrong one gives the same failure for each requested guest.
        found = (_KINDS.get(_text(row.get("type"))), _integer(row.get("vmid")))
        if found == (kind, guest) and not policy.is_denied(kind, guest):
            return _text(row.get("node"))
    # The guest does not exist, or the policy denies it.
    raise ReadError(ReadCode.REFUSED)


def _guest_status(policy: Policy, request: ReadRequest, get: _Get) -> tuple[str, dict[str, Any]]:
    node, guest = _guest_node(policy, request, get), request.target_id
    path = ReadPath.CT_STATUS if request.target_kind == "ct" else ReadPath.VM_STATUS
    status = _members(_GUEST | {"vmid": _integer}, get(path, node=node, guest=guest), ("vmid", "status"))
    if status.pop("vmid") != guest:
        raise ReadError(ReadCode.UNAVAILABLE)  # It can be the status of a denied guest.
    return node, status


def _guest_config(policy: Policy, request: ReadRequest, get: _Get) -> tuple[str, dict[str, Any]]:
    node, kind = _guest_node(policy, request, get), request.target_kind
    path = ReadPath.CT_CONFIG if kind == "ct" else ReadPath.VM_CONFIG
    # PVE always sends the digest. Without it, the reply is not a configuration.
    return node, _members(_CONFIGS[kind], get(path, node=node, guest=request.target_id), ("digest",))


def _guest_snapshots(policy: Policy, request: ReadRequest, get: _Get) -> tuple[str, dict[str, Any]]:
    node = _guest_node(policy, request, get)
    path = ReadPath.CT_SNAPSHOTS if request.target_kind == "ct" else ReadPath.VM_SNAPSHOTS
    rows = [_members(_SNAPSHOT, row, ("name",)) for row in _rows(get(path, node=node, guest=request.target_id))]
    # PVE adds a row with this reserved name for the present state, which is not a snapshot.
    return node, {"snapshots": [row for row in rows if row["name"] != "current"]}


def _storages(node: str, get: _Get) -> list[dict[str, Any]]:
    return [_members(_STORAGE, row, ("storage", "content")) for row in _rows(get(ReadPath.STORAGES, node=node))]


def _storage_list(policy: Policy, request: ReadRequest, get: _Get) -> tuple[str, dict[str, Any]]:
    node = str(request.target_id)
    return node, {"storages": _storages(node, get)}


def _backup_guest(storage: str, row: dict[str, Any]) -> tuple[str, int] | None:
    """Return the guest of a backup, or None if its name and the other members do not prove the same guest.

    For a renamed file PVE guesses the guest ID, so ``vmid`` alone can hide a denied guest.
    """
    owner, _, volume = _text(row.get("volid")).partition(":")
    match = _VOLUME.fullmatch(volume)
    if owner != storage or not match:
        return None
    kind = match["kind"] or _KINDS[match["subtype"]]
    guest = int(match["file_id"] or match["snapshot_id"])
    if _KINDS.get(_text(row.get("subtype", ""))) != kind or _integer(row.get("vmid")) != guest:
        return None
    return kind, guest


def _backup_list(policy: Policy, request: ReadRequest, get: _Get) -> tuple[str, dict[str, Any]]:
    node = str(request.target_id)
    backups: list[dict[str, Any]] = []
    unread = []
    # The reply contains each collected row, so below zero it is above its cap. Stop then, and do not collect
    # the backups of all storages first. The time limit covers the number of the calls.
    space = _limit(policy, "max_inventory_bytes")
    for storage in _storages(node, get):
        name = storage["storage"]
        if "backup" not in storage["content"].split(","):
            continue
        if not (storage.get("active") and storage.get("enabled")):
            unread.append(name)
            continue
        for row in _rows(get(ReadPath.BACKUPS, node=node, storage=name)):
            found = _backup_guest(name, row)
            # A backup without a proved guest can belong to a denied one, so it is left out also.
            if found and not policy.is_denied(*found):
                kind, guest = found
                backup = {"storage": name, "vmid": guest, "kind": kind, **_members(_BACKUP, row, ("volid",))}
                space -= _size(json.dumps(backup, ensure_ascii=False, separators=(",", ":")))
                if space < 0:
                    raise ReadError(ReadCode.TRUNCATED)
                backups.append(backup)
    return node, {"backups": backups, "unread_storages": unread}


def _task_status(row: dict[str, Any]) -> str:
    """Return one word of a closed list. The text of a failure can contain a command, an address or another guest."""
    if "endtime" not in row:
        return "running"
    if "status" not in row:
        return "unknown"
    status = _text(row["status"])
    return "ok" if status == "OK" else "warnings" if status.startswith("WARNINGS:") else "failed"


def _task_list(policy: Policy, request: ReadRequest, get: _Get) -> tuple[str, dict[str, Any]]:
    """Return the latest tasks, without the UPID: it contains the user, and can contain the name of an API token."""
    node = str(request.target_id)
    tasks = []
    for row in _rows(get(ReadPath.TASKS, node=node)):
        # A task without one proved guest can include a denied one, so it is left out also. Examples are a
        # backup of more than one guest, which has no target, and a task for a volume.
        target = row.get("id")
        if target is None or not _GUEST_ID.fullmatch(_text(target)):
            continue
        # The type does not always show the kind. A guest ID is unique in the cluster, so check both.
        if any(policy.is_denied(kind, int(target)) for kind in _KINDS.values()):
            continue
        shown = _members(_TASK, row, ("type", "starttime"))
        tasks.append({"vmid": int(target), **shown, "status": _task_status(row)})
    tasks.sort(key=lambda task: task["starttime"], reverse=True)
    return node, {"tasks": tasks[:_MAX_TASKS]}


_READERS = {
    "node.status": _node_status,
    "guest.list": _guest_list,
    "guest.status": _guest_status,
    "guest.config": _guest_config,
    "guest.snapshots": _guest_snapshots,
    "storage.list": _storage_list,
    "backup.list": _backup_list,
    "task.list": _task_list,
}


def read_metadata(policy: Policy, request: ReadRequest, client: PveReadClient) -> dict[str, Any]:
    """Return the ``pve-read.v1`` reply of one R0 action, or raise ``ReadError``.

    A refused request causes no network call, except a read of one denied guest: an early refusal would show
    that it is denied. That call does not name the guest. One time limit covers all calls of the read.
    """
    if not (request.names_guest and request.target_kind in METADATA_ACTIONS.get(request.action, ())):
        authorize_read(policy, request)
    if request.action not in METADATA_ACTIONS:
        raise ReadError(ReadCode.REFUSED)
    deadline = time.monotonic() + _limit(policy, "read_timeout_seconds")
    observed_at = int(time.time())
    node, data = _READERS[request.action](policy, request, partial(client.get, deadline=deadline))
    return build_envelope(policy, request, node=node, observed_at=observed_at, data=data)
