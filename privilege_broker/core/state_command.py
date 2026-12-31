"""Command for the broker host: find work in progress, copy the database, check the service and its settings.

It only reads the database, also while the service runs, and never migrates it.
``ready`` and ``facts`` do not open the database. They call the running service.
``check-config`` does neither. ``pve.state_command`` gives it and the lease key of ``facts``, because the
settings belong to the providers.
``docs/database.md`` describes the commands and their status codes.
"""

from __future__ import annotations

import argparse
import http.client
import json
import os
import re
import signal
import sqlite3
import sys
import time
from collections.abc import Callable, Iterator, Mapping
from contextlib import closing, contextmanager
from pathlib import Path

from .codes import Code
from .migrations import STEPS, SchemaVersionError, schema_number, stored_number
from .monitoring import load_token
from .pickup import pve_claim_active, pve_picked_up, pve_row_expired, unifi_expired, unifi_grant_deadline
from .store import DatabaseRefusedError, check_owner, has_table, open_read_only

_FAILED = 1
_IN_PROGRESS = 3
_TOKEN_SETTING = "PVE_BROKER_MONITORING_TOKEN_FILE"
#: Where the service listens in its image. ``ready`` runs in that container.
_SERVICE = ("127.0.0.1", 8940)
#: The image sets it. uvicorn reads it for its port, so it also moves this command.
_PORT_SETTING = "UVICORN_PORT"
#: For the whole check. ``/ready`` ends in less than 10 seconds.
_READY_SECONDS = 15.0
#: More than the refusal of a closed service needs.
_REPLY_BYTES = 1024
#: More than the metrics need.
_METRICS_BYTES = 1024 * 1024
_LAST_CALL = re.compile(
    rb'^privilege_broker_component_last_call_timestamp_seconds\{component="([a-z_]{1,32})"\} ([0-9]{1,12})$', re.M
)


class StateCommandError(RuntimeError):
    """The command cannot do its work. The message is for the deployer."""


def _open_database(path: Path, *, newer: bool = False) -> sqlite3.Connection:
    """Open the database of this or an earlier release, only as its owner. *newer* permits also a newer one."""
    check_owner(path, "--database")
    connection = open_read_only(path)
    try:
        if not newer:
            schema_number(connection)
        if not has_table(connection, "broker_requests"):
            raise StateCommandError("--database is not a database of the broker")
    except BaseException:
        connection.close()
        raise
    return connection


def _pve_in_progress(row: sqlite3.Row, now: int) -> bool:
    """A request that waits for its decision or for its pickup, or a grant without a result, until that deadline."""
    waits = row["status"] == "pending" or (row["status"] == "approved" and not pve_picked_up(row))
    return pve_claim_active(row, now) or (waits and not pve_row_expired(row, now))


def _unifi_in_progress(row: sqlite3.Row, now: int) -> bool:
    """The same, and a grant without a result until its deadline."""
    if row["claimed_at"] is not None:
        return row["result"] is None and now < unifi_grant_deadline(row["expires_at"], row["claimed_at"])
    waits = row["status"] in ("pending", "approved")
    return waits and not unifi_expired(row["status"], row["expires_at"], now, claimed=False)


def in_progress(database: Path, now: int | None = None) -> tuple[int, int]:
    """Return how many PVE and UniFi requests have a deadline that is not over."""
    now = int(time.time()) if now is None else now
    with closing(_open_database(database)) as connection:
        columns = "status, expires_at, certificate_fetched"
        # A database before schema step 16 has no claims of PVE requests.
        if schema_number(connection) >= 16:
            columns += ", execution_mode, claimed_at, grant_expires_at, result_state"
        rows = connection.execute(f"SELECT {columns} FROM broker_requests").fetchall()
        unifi_rows = []
        # A database of the first releases has no UniFi table.
        if has_table(connection, "unifi_broker_requests"):
            query = "SELECT status, expires_at, claimed_at, result FROM unifi_broker_requests"
            unifi_rows = connection.execute(query).fetchall()
    return (
        sum(_pve_in_progress(row, now) for row in rows),
        sum(_unifi_in_progress(row, now) for row in unifi_rows),
    )


def backup(database: Path) -> bytes:
    """Return a complete copy that passed the integrity check.

    The copy is in memory, so a failure leaves no file behind. SQLite includes
    the changes of the WAL file.
    """
    with closing(_open_database(database)) as source, closing(sqlite3.connect(":memory:")) as copy:
        source.backup(copy)
        if [row[0] for row in copy.execute("PRAGMA integrity_check")] != ["ok"]:
            raise StateCommandError("the database is damaged: its copy does not pass the integrity check")
        return copy.serialize()


def schema(database: Path) -> dict[str, int]:
    """Return the schema step of the database, also of a newer release, and the last step of this release."""
    with closing(_open_database(database, newer=True)) as connection:
        return {"database": stored_number(connection), "release": len(STEPS)}


def _write_output(data: bytes) -> None:
    """Write all of *data* without a buffer, so that each failure comes before the status."""
    rest = memoryview(data)
    try:
        while rest:
            rest = rest[os.write(sys.stdout.fileno(), rest) :]
    except OSError as exc:
        raise StateCommandError(f"the copy is not complete: {exc.strerror}") from exc


@contextmanager
def _time_limit(seconds: float) -> Iterator[None]:
    """Raise ``TimeoutError`` after *seconds*, also when a reply arrives byte by byte."""

    def expire(*_: object) -> None:
        raise TimeoutError

    previous = signal.signal(signal.SIGALRM, expire)
    signal.setitimer(signal.ITIMER_REAL, seconds)
    try:
        yield
    finally:
        signal.setitimer(signal.ITIMER_REAL, 0)
        signal.signal(signal.SIGALRM, previous)


def tcp_port(value: str) -> int:
    """Accept only ASCII digits in 1-65535."""
    if not (value.isascii() and value.isdigit() and 1 <= int(value) <= 65535):
        raise ValueError
    return int(value)


def _service_address(port: int | None) -> tuple[str, int]:
    """The host is fixed. *port* comes before the setting, the setting before the default."""
    host, default = _SERVICE
    if port is not None:
        return host, port
    value = os.environ.get(_PORT_SETTING)
    try:
        return host, default if value is None else tcp_port(value)
    except ValueError:
        raise StateCommandError(f"{_PORT_SETTING} must be a port in 1-65535") from None


def _get(
    address: tuple[str, int], path: str, headers: Mapping[str, str], limit: int = _REPLY_BYTES
) -> tuple[int, bytes]:
    """Call the service directly: ``http.client`` uses no proxy and follows no redirect."""
    with closing(http.client.HTTPConnection(*address)) as connection:
        connection.request("GET", path, headers=headers)
        with connection.getresponse() as reply:
            return reply.status, reply.read(limit)


def _is_closed_refusal(status: int, body: bytes) -> bool:
    try:
        reply = json.loads(body)
    except (ValueError, RecursionError):
        return False
    return status == 503 and isinstance(reply, dict) and reply.get("code") == Code.SERVICE_CLOSED


@contextmanager
def _monitoring(port: int | None = None) -> Iterator[tuple[tuple[str, int], dict[str, str]]]:
    """Give the address of the service and the header with the token, for calls within the time limit.

    No message contains the token or a text that the service sent.
    """
    token_file = os.environ.get(_TOKEN_SETTING, "")
    if not token_file:
        raise StateCommandError(f"{_TOKEN_SETTING} is not set")
    address = _service_address(port)
    try:
        with _time_limit(_READY_SECONDS):
            try:
                token = load_token(Path(token_file))
            except ValueError as exc:
                raise StateCommandError(f"{_TOKEN_SETTING} is invalid: {exc}") from None
            yield address, {"Authorization": f"Bearer {token}"}
    except TimeoutError:
        raise StateCommandError("the service did not answer in time") from None
    except (OSError, http.client.HTTPException):
        raise StateCommandError("the service did not give a usable reply") from None


def ready(*, closed: bool, port: int | None = None) -> None:
    """Return only when the service is ready and, with *closed*, also refuses calls."""
    with _monitoring(port) as (address, headers):
        status, _ = _get(address, "/ready", headers)
        if status != 200:
            raise StateCommandError(f"/ready replied with status {status}, not 200")
        if closed and not _is_closed_refusal(*_get(address, "/health", {})):
            raise StateCommandError("the service is not closed")


def last_calls() -> dict[str, int]:
    """Return the time of the last call of each component from the metrics of the running service."""
    with _monitoring() as (address, headers):
        status, body = _get(address, "/metrics", headers, _METRICS_BYTES)
    found = {name.decode(): int(seen) for name, seen in _LAST_CALL.findall(body)}
    if status != 200 or not found:
        raise StateCommandError("the service gave no times of its components")
    return found


def main(
    argv: list[str] | None = None,
    *,
    check_config: Callable[[], None] | None = None,
    lease_key: Callable[[], str] | None = None,
) -> int:
    """Return 0 for success, 1 when the command cannot do its work, 3 with work in progress.

    *check_config* raises ``StateCommandError`` for an invalid setting. *lease_key* does the same, and
    returns the fingerprint of the public lease key.
    """
    parser = argparse.ArgumentParser(
        prog="privilege-broker-state",
        description="Find work in progress of the broker, copy its database, check its service and its settings.",
    )
    commands = parser.add_subparsers(dest="command", required=True)
    for name, text in (
        ("in-progress", "end with status 3 while a deadline is not over"),
        ("backup", "write a checked copy of the database to the standard output"),
        ("schema", "write the schema step of the database and of this release as JSON"),
    ):
        command = commands.add_parser(name, help=text)
        command.add_argument("--database", type=Path, required=True, help="the database of the service; only read")
    command = commands.add_parser("ready", help="end with status 0 only when the running service is ready")
    command.add_argument("--closed", action="store_true", help="the service must also refuse calls as closed")
    command.add_argument("--port", type=tcp_port, help=f"port of the service; default: {_PORT_SETTING}, else 8940")
    if check_config is not None:
        commands.add_parser("check-config", help="check all settings of the service in the environment")
    if lease_key is not None:
        text = "write the fingerprint of the public lease key and the last calls of the components as JSON"
        commands.add_parser("facts", help=text)
    arguments = parser.parse_args(argv)
    try:
        if arguments.command == "check-config":
            check_config()
            print("the settings are valid")
            return 0
        if arguments.command == "facts":
            print(json.dumps({"lease_key": lease_key(), "last_calls": last_calls()}))
            return 0
        if arguments.command == "ready":
            ready(closed=arguments.closed, port=arguments.port)
            return 0
        if arguments.command == "backup":
            # Without it, SQLite puts /dev/null in its place, and the copy would be lost without an error.
            if sys.stdout is None:
                raise StateCommandError("the standard output is closed")
            _write_output(backup(arguments.database))
            return 0
        if arguments.command == "schema":
            print(json.dumps(schema(arguments.database)))
            return 0
        pve, unifi = in_progress(arguments.database)
        print(f"in progress: {pve} PVE, {unifi} UniFi")
        return _IN_PROGRESS if pve or unifi else 0
    except (StateCommandError, DatabaseRefusedError, SchemaVersionError) as exc:
        message = str(exc)
    except sqlite3.Error as exc:
        message = f"the database cannot be read: {exc}"
    print(f"privilege-broker-state: {message}", file=sys.stderr)
    return _FAILED


if __name__ == "__main__":  # pragma: no cover - exercised through main()
    sys.exit(main())
