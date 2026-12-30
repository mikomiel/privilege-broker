"""The numbered schema steps of the broker database.

``PRAGMA user_version`` holds the number of the last step that ran. This module
is the only place that creates or changes a table or an index of the broker.
To add a step, follow "Add a schema step" in ``docs/database.md``.
"""

from __future__ import annotations

import hashlib
import sqlite3
import time
import uuid
from collections.abc import Callable

from .store import Store

#: How long a start waits for another process that holds the database.
WAL_WAIT_SECONDS = 5.0
_WAL_RETRY_SECONDS = 0.05

#: Runs one SQL statement. A step gets only this and not the connection, because
#: ``executescript`` would commit the transaction of the step.
Execute = Callable[..., sqlite3.Cursor]


class SchemaVersionError(RuntimeError):
    """The database was written by a release with more schema steps."""


_STEP_1_TABLES = (
    """
    CREATE TABLE IF NOT EXISTS broker_passkeys (
        credential_id TEXT PRIMARY KEY,
        operator TEXT NOT NULL,
        public_key BLOB NOT NULL,
        sign_count INTEGER NOT NULL
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS broker_enrollments (
        enrollment_id TEXT PRIMARY KEY,
        operator TEXT NOT NULL,
        challenge BLOB NOT NULL,
        expires_at INTEGER NOT NULL,
        status TEXT NOT NULL
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS broker_bootstrap_state (
        state TEXT PRIMARY KEY,
        consumed_at INTEGER NOT NULL
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS broker_requests (
        request_id TEXT PRIMARY KEY,
        action TEXT NOT NULL,
        ct_id INTEGER NOT NULL,
        reason TEXT NOT NULL,
        requester TEXT NOT NULL,
        self_reported_hostname TEXT NOT NULL,
        mtls_identity TEXT NOT NULL,
        observed_source_ip TEXT NOT NULL,
        ssh_public_key TEXT NOT NULL,
        ssh_fingerprint TEXT NOT NULL,
        request_nonce TEXT NOT NULL,
        canonical TEXT NOT NULL,
        digest TEXT NOT NULL,
        status TEXT NOT NULL,
        expires_at INTEGER NOT NULL,
        approved_by TEXT,
        lease_id TEXT,
        lease_json TEXT,
        certificate_fetched INTEGER DEFAULT 0
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS broker_challenges (
        request_id TEXT PRIMARY KEY,
        challenge BLOB NOT NULL,
        expires_at INTEGER NOT NULL
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS broker_audit_events (
        event_id INTEGER PRIMARY KEY AUTOINCREMENT,
        created_at INTEGER NOT NULL,
        request_id TEXT NOT NULL,
        event TEXT NOT NULL,
        summary TEXT NOT NULL
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS unifi_broker_requests (
        request_id TEXT PRIMARY KEY,
        proposal TEXT NOT NULL,
        digest TEXT NOT NULL,
        requester TEXT NOT NULL,
        source TEXT NOT NULL,
        status TEXT NOT NULL,
        expires_at INTEGER NOT NULL,
        challenge BLOB,
        challenge_expires INTEGER,
        approved_by TEXT,
        claimed_at INTEGER,
        claimed_by TEXT,
        result TEXT,
        scope_key TEXT
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS unifi_broker_meta (
        key TEXT PRIMARY KEY,
        value TEXT NOT NULL
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS broker_operator_challenges (
        challenge_id TEXT PRIMARY KEY,
        challenge BLOB NOT NULL,
        expires_at INTEGER NOT NULL
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS broker_operator_sessions (
        token_hash TEXT PRIMARY KEY,
        operator TEXT NOT NULL,
        created_at INTEGER NOT NULL,
        expires_at INTEGER NOT NULL
    )
    """,
)

#: Columns that releases before 0.7.0 did not create.
_STEP_1_COLUMNS = (
    ("broker_requests", "certificate_serial", "INTEGER"),
    ("broker_requests", "created_at", "INTEGER"),
    ("broker_requests", "pickup_deadline", "INTEGER"),
    ("unifi_broker_requests", "scope_key", "TEXT"),
    ("unifi_broker_requests", "created_at", "INTEGER"),
    ("unifi_broker_requests", "pickup_deadline", "INTEGER"),
)

_STEP_1_INDEXES = (
    """
    CREATE INDEX IF NOT EXISTS idx_broker_requests_created
        ON broker_requests (created_at DESC, request_id)
    """,
    """
    CREATE INDEX IF NOT EXISTS idx_broker_requests_pending
        ON broker_requests (expires_at, request_id)
        WHERE status = 'pending'
    """,
    """
    CREATE INDEX IF NOT EXISTS idx_unifi_requests_created
        ON unifi_broker_requests (created_at DESC, request_id)
    """,
    """
    CREATE INDEX IF NOT EXISTS idx_unifi_requests_pending
        ON unifi_broker_requests (expires_at, request_id)
        WHERE status = 'pending'
    """,
    """
    CREATE INDEX IF NOT EXISTS idx_unifi_work_approved
        ON unifi_broker_requests (status, claimed_at, scope_key, expires_at, request_id)
        WHERE claimed_at IS NULL AND scope_key IS NOT NULL
    """,
    """
    CREATE INDEX IF NOT EXISTS idx_unifi_work_recover
        ON unifi_broker_requests (claimed_by, result, scope_key, claimed_at, request_id, expires_at)
        WHERE result IS NULL AND scope_key IS NOT NULL
    """,
    """
    CREATE INDEX IF NOT EXISTS idx_unifi_prune_unclaimed
        ON unifi_broker_requests (expires_at, request_id)
        WHERE claimed_at IS NULL AND status IN ('pending', 'approved', 'denied', 'expired')
    """,
    """
    CREATE INDEX IF NOT EXISTS idx_unifi_prune_terminal
        ON unifi_broker_requests (claimed_at, expires_at, request_id)
        WHERE claimed_at IS NOT NULL AND result IS NOT NULL
    """,
    """
    CREATE INDEX IF NOT EXISTS idx_unifi_scope_key_missing
        ON unifi_broker_requests (request_id)
        WHERE scope_key IS NULL
    """,
)


def _step_1(execute: Execute) -> None:
    """Create the schema of release 0.7.0, or complete the one of an earlier release.

    No release up to 0.7.0 stored a number, so this step accepts an empty
    database and the tables of each of them. Later steps do not need to.
    """
    for statement in _STEP_1_TABLES:
        execute(statement)
    for table, column, kind in _STEP_1_COLUMNS:
        if column not in {row["name"] for row in execute(f"PRAGMA table_info({table})")}:
            execute(f"ALTER TABLE {table} ADD COLUMN {column} {kind}")
    for table, event in (
        ("broker_requests", "request_created"),
        ("unifi_broker_requests", "unifi_request_created"),
    ):
        # Without an audit event, the deadline of 300 seconds gives the time.
        execute(
            f"""
            UPDATE {table}
            SET created_at = COALESCE(
                (
                    SELECT MIN(e.created_at) FROM broker_audit_events e
                    WHERE e.request_id = {table}.request_id AND e.event = ?
                ),
                MAX(0, expires_at - 300)
            )
            WHERE created_at IS NULL
            """,
            (event,),
        )
    for statement in _STEP_1_INDEXES:
        execute(statement)


def _step_2(execute: Execute) -> None:
    """Add the open passkey ceremonies. The earlier challenge tables stay for release 0.7.0."""
    execute(
        """
        CREATE TABLE broker_ceremonies (
            sequence INTEGER PRIMARY KEY AUTOINCREMENT,
            ceremony_id TEXT NOT NULL UNIQUE,
            purpose TEXT NOT NULL,
            subject TEXT NOT NULL,
            challenge BLOB NOT NULL UNIQUE,
            nonce BLOB NOT NULL,
            expires_at INTEGER NOT NULL
        )
        """
    )


def _step_3(execute: Execute) -> None:
    """Add the single row that a readiness check writes to prove a commit."""
    execute(
        """
        CREATE TABLE broker_readiness (
            id INTEGER PRIMARY KEY CHECK (id = 1),
            checked_at INTEGER NOT NULL
        )
        """
    )


def _step_4(execute: Execute) -> None:
    """Add one total for each audit event name, with the events that are stored now."""
    execute("CREATE TABLE broker_event_totals (event TEXT PRIMARY KEY, total INTEGER NOT NULL)")
    execute("INSERT INTO broker_event_totals SELECT event, COUNT(*) FROM broker_audit_events GROUP BY event")


def _step_5(execute: Execute) -> None:
    """Add the optional key of a PVE create call. A present row has none."""
    execute("ALTER TABLE broker_requests ADD COLUMN idempotency_key TEXT")
    execute(
        """
        CREATE UNIQUE INDEX idx_broker_requests_idempotency
            ON broker_requests (mtls_identity, idempotency_key)
            WHERE idempotency_key IS NOT NULL
        """
    )


def _step_6(execute: Execute) -> None:
    """Add the optional key of a UniFi create call. A present row has none."""
    execute("ALTER TABLE unifi_broker_requests ADD COLUMN idempotency_key TEXT")
    execute(
        """
        CREATE UNIQUE INDEX idx_unifi_requests_idempotency
            ON unifi_broker_requests (requester, idempotency_key)
            WHERE idempotency_key IS NOT NULL
        """
    )


def _step_7(execute: Execute) -> None:
    """Add the report of the worker. A present row has none and expects none."""
    for column in ("result_state TEXT", "result_code TEXT", "reported_at INTEGER", "report_expected INTEGER"):
        execute(f"ALTER TABLE broker_requests ADD COLUMN {column}")


def _step_8(execute: Execute) -> None:
    """Add the admins, and give each present passkey a record and an admin.

    ``broker_passkeys`` does not change: it stays the set of active passkeys for
    each release. Unknown times stay NULL. Sessions end, because a present one
    does not name its passkey.
    """
    execute(
        """
        CREATE TABLE broker_admins (
            admin_id TEXT PRIMARY KEY,
            user_handle BLOB NOT NULL UNIQUE,
            display_name TEXT NOT NULL,
            created_at INTEGER,
            created_by TEXT,
            removed_at INTEGER
        )
        """
    )
    execute("CREATE UNIQUE INDEX idx_broker_admins_name ON broker_admins (display_name) WHERE removed_at IS NULL")
    execute(
        """
        CREATE TABLE broker_passkey_records (
            credential_id TEXT PRIMARY KEY,
            admin_id TEXT NOT NULL,
            name TEXT NOT NULL,
            public_key BLOB NOT NULL,
            backup_eligible INTEGER,
            backed_up INTEGER,
            created_at INTEGER,
            last_used_at INTEGER,
            revoked_at INTEGER,
            revoked_by TEXT
        )
        """
    )
    execute("CREATE INDEX idx_broker_passkey_records_admin ON broker_passkey_records (admin_id)")
    for table in ("broker_requests", "unifi_broker_requests"):
        for column in ("approved_admin_id", "approved_passkey"):
            execute(f"ALTER TABLE {table} ADD COLUMN {column} TEXT")
    for column in ("session_id", "admin_id", "credential_id"):
        execute(f"ALTER TABLE broker_operator_sessions ADD COLUMN {column} TEXT")
    execute("DELETE FROM broker_operator_sessions")

    for (operator,) in execute("SELECT DISTINCT operator FROM broker_passkeys").fetchall():
        admin_id = str(uuid.uuid4())
        # Enrollment used this handle, and a discoverable passkey returns it.
        user_handle = hashlib.sha256(f"pve-broker:{operator}".encode()).digest()
        execute(
            "INSERT INTO broker_admins (admin_id, user_handle, display_name) VALUES (?, ?, ?)",
            (admin_id, user_handle, operator),
        )
        execute(
            """
            INSERT INTO broker_passkey_records (credential_id, admin_id, name, public_key)
            SELECT credential_id, ?, 'Passkey ' || ROW_NUMBER() OVER (ORDER BY rowid), public_key
            FROM broker_passkeys WHERE operator = ?
            """,
            (admin_id, operator),
        )
    execute(
        """
        INSERT OR IGNORE INTO broker_bootstrap_state (state, consumed_at)
        SELECT 'consumed', CAST(strftime('%s', 'now') AS INTEGER) WHERE EXISTS (SELECT 1 FROM broker_passkeys)
        """
    )


def _step_9(execute: Execute) -> None:
    """Add the proposed changes of the admins and the events of the applied ones.

    The highest ``sequence`` is the revision of the admins. An event of the host
    command has no document and no evidence.
    """
    execute(
        """
        CREATE TABLE broker_identity_pending (
            session_id TEXT PRIMARY KEY,
            change_id TEXT NOT NULL UNIQUE,
            document TEXT NOT NULL,
            expires_at INTEGER NOT NULL
        )
        """
    )
    execute(
        """
        CREATE TABLE broker_identity_events (
            sequence INTEGER PRIMARY KEY AUTOINCREMENT,
            created_at INTEGER NOT NULL,
            kind TEXT NOT NULL,
            actor TEXT NOT NULL,
            target TEXT NOT NULL,
            document TEXT,
            digest TEXT,
            purpose TEXT,
            nonce BLOB,
            passkey TEXT,
            authenticator_data BLOB,
            client_data BLOB,
            signature BLOB
        )
        """
    )


def _step_10(execute: Execute) -> None:
    """Add the open registrations of new passkeys.

    A row with a credential ID is a candidate. It gives no authority: only
    ``broker_passkeys`` does. The challenges are in ``broker_ceremonies``.
    """
    execute(
        """
        CREATE TABLE broker_registrations (
            registration_id TEXT PRIMARY KEY,
            purpose TEXT NOT NULL,
            created_by TEXT NOT NULL,
            session_id TEXT,
            admin_id TEXT,
            name TEXT,
            user_handle BLOB NOT NULL,
            token_hash TEXT UNIQUE,
            algorithms TEXT NOT NULL,
            expires_at INTEGER NOT NULL,
            credential_id TEXT UNIQUE,
            public_key BLOB,
            sign_count INTEGER
        )
        """
    )


def _step_11(execute: Execute) -> None:
    """Add the delivery state of the notice to each event.

    Only a new event gets a notice. No release stored an event without this
    state, so a present one comes from a development version.
    """
    for column in (
        "actor_name TEXT",
        "notice TEXT NOT NULL DEFAULT 'pending'",
        "notice_attempts INTEGER NOT NULL DEFAULT 0",
        "notice_due INTEGER NOT NULL DEFAULT 0",
    ):
        execute(f"ALTER TABLE broker_identity_events ADD COLUMN {column}")
    execute("UPDATE broker_identity_events SET notice = 'disabled'")


def _step_12(execute: Execute) -> None:
    """Index the approvals that wait, and store the expiry of requests that ended before the upgrade.

    They get one event together, so that no alert fires for an old approval.
    """
    execute(
        """
        CREATE INDEX idx_broker_requests_waiting
            ON broker_requests (expires_at, request_id)
            WHERE status = 'approved' AND COALESCE(certificate_fetched, 0) = 0
        """
    )
    execute(
        """
        CREATE INDEX idx_unifi_requests_waiting
            ON unifi_broker_requests (expires_at, request_id)
            WHERE status = 'approved' AND claimed_at IS NULL
        """
    )
    now = int(time.time())
    pve = execute(
        """
        UPDATE broker_requests SET status = 'expired'
        WHERE expires_at < ?
          AND (status = 'pending' OR (status = 'approved' AND COALESCE(certificate_fetched, 0) = 0))
        """,
        (now,),
    ).rowcount
    unifi = execute(
        """
        UPDATE unifi_broker_requests SET status = 'expired'
        WHERE expires_at <= ? AND claimed_at IS NULL AND status IN ('pending', 'approved')
        """,
        (now,),
    ).rowcount
    if not pve + unifi:
        return
    summary = f"stored the expiry of {pve} PVE and {unifi} UniFi request(s) that ended before the upgrade"
    execute(
        "INSERT INTO broker_audit_events (created_at, request_id, event, summary) "
        "VALUES (?, 'request-expiry', 'request_expired', ?)",
        (now, summary),
    )
    execute(
        "INSERT INTO broker_event_totals (event, total) VALUES ('request_expired', 1) "
        "ON CONFLICT (event) DO UPDATE SET total = total + 1"
    )


def _step_13(execute: Execute) -> None:
    """Add the unknown outcomes of UniFi claims, and mark those that exist at the upgrade.

    A marked claim gets no event, so that no alert fires for an old case. Retention
    keeps an open case, and can delete a checked one that has no result.
    """
    for column in ("outcome_unknown_at INTEGER", "outcome_checked_at INTEGER", "outcome_checked_by TEXT"):
        execute(f"ALTER TABLE unifi_broker_requests ADD COLUMN {column}")
    execute(
        """
        UPDATE unifi_broker_requests SET outcome_unknown_at = :now
        WHERE claimed_at IS NOT NULL
          AND (
            (result IS NULL AND MIN(expires_at, claimed_at + 90) <= :now)
            OR instr(result, '"state":"uncertain"') > 0
          )
        """,
        {"now": int(time.time())},
    )
    execute(
        """
        CREATE INDEX idx_unifi_outcome_due
            ON unifi_broker_requests (claimed_at, request_id)
            WHERE claimed_at IS NOT NULL AND outcome_unknown_at IS NULL
              AND (result IS NULL OR instr(result, '"state":"uncertain"') > 0)
        """
    )
    execute("DROP INDEX idx_unifi_prune_terminal")
    execute(
        """
        CREATE INDEX idx_unifi_prune_terminal
            ON unifi_broker_requests (claimed_at, expires_at, request_id)
            WHERE claimed_at IS NOT NULL
              AND (outcome_checked_at IS NOT NULL OR (result IS NOT NULL AND outcome_unknown_at IS NULL))
        """
    )


def _step_14(execute: Execute) -> None:
    """Add the unknown outcomes of PVE requests, and mark those that exist at the upgrade without an event."""
    for column in ("outcome_unknown_at INTEGER", "outcome_checked_at INTEGER", "outcome_checked_by TEXT"):
        execute(f"ALTER TABLE broker_requests ADD COLUMN {column}")
    execute(
        """
        UPDATE broker_requests SET outcome_unknown_at = :now
        WHERE result_state = 'uncertain'
           OR (report_expected = 1 AND result_state IS NULL AND expires_at <= :now - 90000)
        """,
        {"now": int(time.time())},
    )
    execute(
        """
        CREATE INDEX idx_broker_requests_report_due
            ON broker_requests (expires_at, request_id)
            WHERE report_expected = 1 AND result_state IS NULL AND outcome_unknown_at IS NULL
        """
    )


def _step_15(execute: Execute) -> None:
    """Index UniFi requests by requester and source for newest-first listing."""
    execute(
        """
        CREATE INDEX idx_unifi_requests_requester_created
            ON unifi_broker_requests (requester, source, created_at DESC, request_id DESC)
        """
    )


def _step_16(execute: Execute) -> None:
    """Add nullable pull-execution columns and partial indexes to PVE requests."""
    for column in (
        "execution_mode TEXT", "target_kind TEXT", "target_id INTEGER",
        "proposal_json TEXT", "arguments_digest TEXT", "claimed_at INTEGER",
        "claimed_by TEXT", "grant_expires_at INTEGER", "result_verified INTEGER",
    ):
        execute(f"ALTER TABLE broker_requests ADD COLUMN {column}")
    for statement in (
        "CREATE INDEX idx_broker_requests_pull_work ON broker_requests (status, claimed_at, expires_at, request_id) "
        "WHERE execution_mode = 'pull' AND claimed_at IS NULL AND status = 'approved'",
        "CREATE INDEX idx_broker_requests_pull_recover "
        "ON broker_requests (claimed_by, result_state, grant_expires_at, claimed_at, request_id) "
        "WHERE execution_mode = 'pull' AND claimed_at IS NOT NULL AND result_state IS NULL",
        "CREATE INDEX idx_broker_requests_requester_created "
        "ON broker_requests (mtls_identity, observed_source_ip, created_at DESC, request_id DESC)",
        "CREATE INDEX idx_broker_requests_pull_outcome_due ON broker_requests (grant_expires_at, request_id) "
        "WHERE execution_mode = 'pull' AND claimed_at IS NOT NULL AND outcome_unknown_at IS NULL "
        "AND (result_state IS NULL OR result_state = 'uncertain')",
    ):
        execute(statement)


def _step_17(execute: Execute) -> None:
    """Add the end of the hold after an approval, also to the index that finds the work of a UniFi executor.

    An approval that exists at the upgrade has no hold.
    """
    for table in ("broker_requests", "unifi_broker_requests"):
        execute(f"ALTER TABLE {table} ADD COLUMN hold_until INTEGER")
    execute("DROP INDEX idx_unifi_work_approved")
    execute(
        """
        CREATE INDEX idx_unifi_work_approved
            ON unifi_broker_requests (status, claimed_at, scope_key, expires_at, request_id, hold_until)
            WHERE claimed_at IS NULL AND scope_key IS NOT NULL
        """
    )


#: Step 1 is the first entry. Only append: a released step never changes.
STEPS: tuple[Callable[[Execute], None], ...] = (
    _step_1,
    _step_2,
    _step_3,
    _step_4,
    _step_5,
    _step_6,
    _step_7,
    _step_8,
    _step_9,
    _step_10,
    _step_11,
    _step_12,
    _step_13,
    _step_14,
    _step_15,
    _step_16,
    _step_17,
)


def migrate(store: Store) -> None:
    """Bring the database of *store* to the last step, or change nothing.

    All missing steps and the new number commit together. A second process waits
    and then finds nothing to do. A database with the last number is only read.
    """
    with store.lock:
        number = schema_number(store.connection)
        _enable_wal(store.connection)
        if number == len(STEPS):
            return
        with store.transaction():
            # Another process can have run the steps before this one got the lock.
            number = schema_number(store.connection)
            for step in STEPS[number:]:
                step(store.connection.execute)
            store.connection.execute(f"PRAGMA user_version = {len(STEPS)}")


def stored_number(connection: sqlite3.Connection) -> int:
    """Return the number of the last step that ran, also of a newer release. Only for a report."""
    return connection.execute("PRAGMA user_version").fetchone()[0]


def schema_number(connection: sqlite3.Connection) -> int:
    """Return the number of the last step that ran, or refuse the database of a newer release."""
    number = stored_number(connection)
    if number > len(STEPS):
        raise SchemaVersionError(
            f"the broker database has schema number {number}, but this release knows only {len(STEPS)}; "
            "start the newer release again, or restore the backup from before its upgrade"
        )
    return number


def _enable_wal(connection: sqlite3.Connection) -> None:
    """Set the journal mode, which SQLite cannot do inside a transaction.

    SQLite does not wait for a lock on this statement, so it is repeated here.
    """
    if connection.execute("PRAGMA journal_mode").fetchone()[0] == "wal":
        return
    deadline = time.monotonic() + WAL_WAIT_SECONDS
    while True:
        try:
            connection.execute("PRAGMA journal_mode=WAL")
            return
        except sqlite3.OperationalError as exc:
            if exc.sqlite_errorcode & 0xFF != sqlite3.SQLITE_BUSY or time.monotonic() >= deadline:
                raise
        time.sleep(_WAL_RETRY_SECONDS)
