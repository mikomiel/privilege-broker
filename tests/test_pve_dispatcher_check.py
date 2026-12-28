# ruff: noqa: F811
"""``privilege-broker-dispatcher --check`` refuses what a start refuses and changes no claim."""

import io
import json
import os
import shutil
import sqlite3
import subprocess
import sys
from contextlib import closing
from pathlib import Path

import pytest
from test_pve_dispatcher import NOW, Runner, _request_json, _write_legacy_claim_schema, config, private_key  # noqa: F401

from privilege_broker.pve.dispatcher import ClaimStore, DispatchConfig, main

_DB = "--claim-db cannot be used: "
_COLUMNS = "lease_id, action, ct_id, state, exit_code, stdout, stderr, created_at, completed_at"
# A dispatcher that stays open: its claims are only in the -wal file.
_PEER = """
import sys
from pathlib import Path
from privilege_broker.pve.dispatcher import ClaimStore
with ClaimStore(Path(sys.argv[1])) as store:
    store.claim("a-lease", "ct.start", 1, 1)
    print("ready", flush=True)
    sys.stdin.readline()
"""


def _options(config: DispatchConfig) -> list[str]:
    return [
        *("--policy", str(config.policy_path), "--lease-public-key", str(config.lease_public_key_path)),
        *("--claim-db", str(config.claim_db_path), "--lxc-conf-dir", str(config.lxc_conf_dir)),
    ]


def _check(config: DispatchConfig) -> int:
    # Any use of standard input or of the runner raises.
    return main([*_options(config), "--check"], stdin=object(), runner=None)


def _start(config: DispatchConfig, private_key) -> tuple[int, dict]:
    out, source = io.StringIO(), io.StringIO(_request_json(private_key))
    status = main(_options(config), stdin=source, stdout=out, runner=Runner(), clock=lambda: NOW)
    return status, json.loads(out.getvalue())


def _snapshot(root: Path) -> dict[Path, tuple]:
    """Everything except the two files that SQLite can leave beside a database."""
    paths = [path for path in root.rglob("*") if not path.name.endswith(("-wal", "-shm"))]
    files = {path: (path.stat().st_mtime_ns, path.read_bytes()) for path in paths if path.is_file()}
    return {path: (path.lstat().st_mode, files.get(path)) for path in paths}


def _closed(db: Path) -> None:
    with ClaimStore(db) as store:
        store.claim("a-lease", "ct.start", 1, 1)


def _no_key(db: Path, columns: str = _COLUMNS) -> None:
    with closing(sqlite3.connect(db)) as other:
        other.execute(f"CREATE TABLE dispatch_claims ({columns})")


@pytest.mark.parametrize(
    ("name", "make", "message", "status"),
    [
        ("policy.json", lambda path: path.write_text("{}"), "policy must be an object with version 2", 1),
        ("policy.json", Path.unlink, "policy file ", 1),
        ("lease.pub", lambda path: path.write_text("synthetic"), "lease public key is unreadable", 1),
        ("claims.sqlite3", Path.mkdir, _DB + "not a regular file", 1),
        ("claims.sqlite3", lambda path: path.write_text("text" * 99), _DB + "file is not", 1),
        ("claims.sqlite3", lambda path: _no_key(path, "lease_id PRIMARY KEY"), _DB + "table dispatch_claims has", 1),
        ("claims.sqlite3", lambda path: path.symlink_to("missing/target"), _DB + "Permission", 1),
        # A start does not notice these: it answers "not_on_this_node", or can run a used lease again.
        ("lxc", shutil.rmtree, "--lxc-conf-dir cannot be used: No such file or directory", 3),
        ("claims.sqlite3", _no_key, _DB + "its schema does not keep a used lease", 0),
        (
            "claims.sqlite3",
            lambda path: _no_key(path, f"{_COLUMNS}, UNIQUE(lease_id, created_at)"),
            _DB + "its schema does not keep a used lease",
            0,
        ),
    ],
)
def test_the_check_refuses_an_unusable_file(name, make, message, status, config, private_key, tmp_path, capsys):
    make(tmp_path / name)
    before = _snapshot(tmp_path)
    assert _check(config) == 1
    assert _snapshot(tmp_path) == before
    output = capsys.readouterr()
    assert output.err.startswith(f"privilege-broker-dispatcher: {message}")
    assert (output.out, output.err.count("\n")) == ("", 1)
    assert (started := _start(config, private_key))[0] == status
    if name in ("policy.json", "lease.pub"):
        assert output.err == f"privilege-broker-dispatcher: {started[1]['error']}\n"


@pytest.mark.parametrize(
    ("path", "mode"),
    [("db", 0o500), ("db/claims.sqlite3", 0o400), ("db/claims.sqlite3-wal", 0o400), (".", 0o500), ("lxc", 0o600)],
)
def test_the_start_and_the_check_need_the_same_permissions(path, mode, config, private_key, tmp_path) -> None:
    (tmp_path / "probe").mkdir(mode=0o500)
    if os.access(tmp_path / "probe", os.W_OK):
        pytest.skip("this account ignores file permissions")
    object.__setattr__(config, "claim_db_path", tmp_path / "db/claims.sqlite3")
    if path.startswith("db"):
        (tmp_path / "db").mkdir()
        _closed(config.claim_db_path)
        (tmp_path / "db/claims.sqlite3-wal").touch()
    (tmp_path / path).chmod(mode)
    try:
        assert _check(config) == 1
        assert _start(config, private_key)[0] == 1
    finally:
        (tmp_path / path).chmod(0o700)


@pytest.mark.parametrize("make", [None, Path.touch, _write_legacy_claim_schema, _closed])
def test_the_check_creates_no_database_and_changes_none(make, config, private_key, tmp_path: Path, capsys) -> None:
    if make is None:
        object.__setattr__(config, "claim_db_path", tmp_path / "new/parent/claims.sqlite3")
    else:
        make(config.claim_db_path)
    before = _snapshot(tmp_path)
    assert _check(config) == 0
    assert _snapshot(tmp_path) == before
    assert capsys.readouterr() == ("privilege-broker-dispatcher: check passed\n", "")
    assert _start(config, private_key)[0] == 0


def test_the_check_keeps_the_claims_of_other_dispatchers(config, tmp_path: Path) -> None:
    db = config.claim_db_path
    crash = tmp_path / "crash ?#%"  # SQLite gets the path in a URI
    crash.mkdir()
    command = [sys.executable, "-c", _PEER, str(db)]
    with subprocess.Popen(command, stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True) as peer:
        assert peer.stdout.readline() == "ready\n"
        # A process that died leaves the same files; the -shm file can also be absent.
        for name in (db.name, f"{db.name}-wal"):
            shutil.copy(tmp_path / name, crash)
        for path in (db, crash / db.name):
            object.__setattr__(config, "claim_db_path", path)
            before = _snapshot(tmp_path)
            assert _check(config) == 0
            assert _snapshot(tmp_path) == before
        peer.stdin.close()
    for path in (db, crash / db.name):
        with closing(sqlite3.connect(path)) as store:
            assert store.execute("SELECT lease_id, state FROM dispatch_claims").fetchall() == [("a-lease", "CLAIMED")]


@pytest.mark.parametrize(
    ("mode", "statement", "message"),
    [
        # The new table is only in the -wal file.
        ("WAL", f"CREATE TABLE dispatch_claims ({_COLUMNS})", "its schema does not keep a used lease"),
        ("DELETE", "BEGIN EXCLUSIVE", "database is locked"),
    ],
)
def test_the_check_refuses_beside_an_open_database(mode, statement, message, config, capsys) -> None:
    with closing(sqlite3.connect(config.claim_db_path, isolation_level=None)) as other:
        other.execute(f"PRAGMA journal_mode={mode}")
        other.execute(statement)
        assert _check(config) == 1
    assert capsys.readouterr().err == f"privilege-broker-dispatcher: --claim-db cannot be used: {message}\n"


def test_the_check_reports_an_unusable_setting(config, capsys) -> None:
    assert main([*_options(config), "--command-timeout", "0", "--check"], stdin=object()) == 1
    assert capsys.readouterr() == ("", "privilege-broker-dispatcher: command_timeout must be a positive integer\n")


def test_an_unknown_argument_ends_with_status_2(config, capsys) -> None:
    with pytest.raises(SystemExit) as ended:
        main([*_options(config), "--check-more"], stdin=object())
    assert ended.value.code == 2


def test_the_check_leaves_no_wal_or_shm_on_closed_wal_db(config) -> None:
    db = config.claim_db_path
    _closed(db)
    sidecars = [db.with_name(db.name + s) for s in ("-wal", "-shm")]
    assert not any(p.exists() for p in sidecars)
    assert _check(config) == 0
    assert not any(p.exists() for p in sidecars)


def test_the_check_accepts_existing_check_lease_with_other_action(config) -> None:
    with ClaimStore(config.claim_db_path) as store:
        store.claim("check", "ct.stop", 99, 1)
    assert _check(config) == 0


def test_the_check_refuses_root_on_non_root_db(config, monkeypatch, capsys) -> None:
    db = config.claim_db_path
    _closed(db)
    real_lstat, real_fstat, db_ino = os.lstat, os.fstat, os.lstat(db).st_ino
    as_user = lambda s: os.stat_result((*s[:4], 1000, *s[5:])) if s.st_ino == db_ino else s  # noqa: E731
    monkeypatch.setattr(os, "geteuid", lambda: 0)
    monkeypatch.setattr(os, "lstat", lambda p, *a, **kw: as_user(real_lstat(p, *a, **kw)))
    monkeypatch.setattr(os, "fstat", lambda fd: as_user(real_fstat(fd)))
    assert _check(config) == 1 and "non-root" in capsys.readouterr().err
    assert not any(db.with_name(db.name + s).exists() for s in ("-wal", "-shm"))
    with pytest.raises(PermissionError):
        ClaimStore.copy_in_memory(db)


def test_copy_in_memory_refuses_symlink_db_and_wal_sidecar(config, tmp_path: Path) -> None:
    db, linked, target = config.claim_db_path, tmp_path / "linked.sqlite3", tmp_path / "target-wal"
    _closed(db)
    linked.symlink_to(db)
    with pytest.raises(OSError):
        ClaimStore.copy_in_memory(linked)
    target.write_bytes(b"")
    db.with_name(db.name + "-wal").symlink_to(target)
    assert _check(config) == 1
    with pytest.raises(OSError):
        ClaimStore.copy_in_memory(db)


def test_copy_in_memory_closes_memory_connection_on_error(tmp_path: Path, monkeypatch) -> None:
    created, real_connect = [], sqlite3.connect

    def tracked(database, *args, **kwargs):
        conn = real_connect(database, *args, **kwargs)
        if database == ":memory:":
            created.append(conn)
        return conn

    monkeypatch.setattr(sqlite3, "connect", tracked)
    (bad := tmp_path / "bad.sqlite3").write_text("not a database" * 20)
    with pytest.raises(sqlite3.DatabaseError):
        ClaimStore.copy_in_memory(bad)
    assert len(created) == 1
    with pytest.raises(sqlite3.ProgrammingError, match="closed"):
        created[0].execute("SELECT 1")
