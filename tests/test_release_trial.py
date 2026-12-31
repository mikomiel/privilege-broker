"""The data checks of scripts/release_trial.sh, without a host, a container or the network."""

import os
import re
import sqlite3
import subprocess
import sys
from pathlib import Path

import pytest

SCRIPT = (Path(__file__).parents[1] / "scripts/release_trial.sh").read_text()
# The functions for the data, and the commands that write and read it in the first step of the trial.
FUNCTIONS = SCRIPT[SCRIPT.index("\nwrite_data() {") : SCRIPT.index('\nif [ "$*" !=')]
(COMMANDS,) = re.findall(r"^write_data\b(?!\().*?(?=\n\nstep )", SCRIPT, re.MULTILINE | re.DOTALL)

# Python in the "container" imports this at its start. It answers for the broker.
BROKER = """
import io, json, urllib.request


def urlopen(request, timeout):
    path = request.full_url.partition("/v1/broker/")[2]
    replies = {
        "enrollments": {"enrollment_id": "enrollment-1"},
        "enrollments/enrollment-1/options": {"challenge": "synthetic"},
        "requests": {"request_id": "req-trial"},
        "lease-public-key": {"public_key": "synthetic-lease-key"},
    }
    name = path.rpartition("/")[2]
    view = {"request_id": name, "status": "cancelled", "digest": f"digest of {name}", "ssh_fingerprint": "synthetic"}
    return io.BytesIO(json.dumps(replies.get(path, view)).encode())


urllib.request.urlopen = urlopen
"""
SHELL = """
set -euo pipefail
fail() { echo "FAIL: $*" >&2; exit 1; }
podman() { shift 4; PYTHONPATH=$TRIAL/broker "$PYTHON" "$@"; }
python3() { "$PYTHON" "$@"; }
schema() { echo 1; }
expect_open() {
    [ "$1" = "$PREVIOUS" ] || "$PYTHON" - "$PVE_BROKER_DATABASE" "$UPDATE" <<'PY'
import sqlite3, sys
sqlite3.connect(sys.argv[1]).executescript(sys.argv[2])
PY
}
"""
DATABASE = """
CREATE TABLE broker_passkeys (credential_id TEXT, public_key BLOB);
CREATE TABLE broker_passkey_records (credential_id TEXT, public_key BLOB);
CREATE TABLE broker_admins (admin_id TEXT);
CREATE TABLE broker_requests (request_id TEXT PRIMARY KEY, status TEXT);
CREATE TABLE broker_audit_events (event TEXT);
INSERT INTO broker_passkeys VALUES ('synthetic', x'5ec7e7');
INSERT INTO broker_passkey_records VALUES ('synthetic', x'5ec7e7');
INSERT INTO broker_admins VALUES ('synthetic');
INSERT INTO broker_requests (rowid, request_id, status) VALUES (5, 'req-trial', 'cancelled');
INSERT INTO broker_audit_events VALUES ('synthetic');
"""


def _trial(tmp_path: Path, update: str) -> subprocess.CompletedProcess[str]:
    """Write the data, change the database as an update can do it, and compare."""
    (tmp_path / "broker").mkdir()
    (tmp_path / "broker/sitecustomize.py").write_text(BROKER)
    database = sqlite3.connect(tmp_path / "broker.db")
    database.executescript(DATABASE)
    database.close()
    environment = {
        "PATH": os.environ["PATH"],
        "PYTHON": sys.executable,
        "TRIAL": str(tmp_path),
        "PREVIOUS": "1.0.0",
        "UPDATE": update,
        "PVE_BROKER_DATABASE": str(tmp_path / "broker.db"),
        "PVE_BROKER_ORIGIN": "https://broker.example.test",
        "PVE_BROKER_RP_ID": "broker.example.test",
        "PVE_BROKER_ENROLLMENT_KEY": "synthetic",
    }
    text = f"{SHELL}{FUNCTIONS}\n{COMMANDS}\nexpect_release 90.0.2 1\n"
    return subprocess.run(["bash", "-c", text], env=environment, capture_output=True, text=True, timeout=60)


def test_the_answer_is_about_the_stored_request_and_not_about_the_first_row(tmp_path) -> None:
    new_first_row = "INSERT INTO broker_requests (rowid, request_id, status) VALUES (1, 'req-new', 'pending')"
    result = _trial(tmp_path, new_first_row)
    assert result.returncode == 0, result.stdout + result.stderr
    assert "ok: 90.0.2 has the data" in result.stdout
    # The log is public: it has no value, also not the ID.
    assert not re.search("req-trial|req-new|5ec7e7|synthetic", result.stdout + result.stderr)


@pytest.mark.parametrize(
    ("update", "table", "column"),
    [
        # The text is equal to the hex form of the BLOB.
        ("UPDATE broker_passkeys SET public_key = '5ec7e7'", "broker_passkeys", "public_key"),
        ("DELETE FROM broker_admins", "broker_admins", "admin_id"),
    ],
)
def test_a_lost_row_and_a_changed_storage_type_fail_without_a_value(tmp_path, update, table, column) -> None:
    result = _trial(tmp_path, update)
    assert result.returncode == 1
    lost = f"{table}: a row is lost or changed, columns ['{column}']"
    assert "ok: 1.0.0 has the data" in result.stdout and lost in result.stdout.splitlines()
    assert "FAIL: 90.0.2 has other data" in result.stderr
    assert not re.search("req-trial|5ec7e7|synthetic", result.stdout + result.stderr)
