"""Storage contract and PostgreSQL implementation for one IPFS node.

The node only sees the small :class:`Storage` protocol: reads, writes, atomic
manifest acceptance and a health probe. Driver, SQL, pool and transaction
details stay in this module. Failures are reported as storage exceptions that
do not depend on HTTP:

* ``MissingObject`` - the requested CID is absent;
* ``CorruptObject`` - stored bytes fail CID, size or canonical-manifest checks;
* ``ConflictObject`` - a manifest references missing or invalid chunks;
* ``StorageUnavailable`` - a transient pool/connection/server condition;
* ``StorageInternalError`` - configuration, permissions, schema, SQL or an
  unknown failure.

The PostgreSQL implementation keeps exact ``bytea`` bytes in ``ipfs.blocks``
and ``ipfs.manifests``. One pool exists per process. Construction performs no
I/O; ``open`` validates credentials, durability settings and the schema, then
starts the pool inside one monotonic startup deadline. ``close`` only closes
the pool: the application must stop new work and wait for running workers
before calling it. SQL is never replayed automatically.
"""


from __future__ import annotations

import logging
import threading
import time
from contextlib import contextmanager
from typing import Any, Iterator, Protocol

import psycopg
from psycopg import sql
from psycopg_pool import ConnectionPool

from .content import (
    CID_RE,
    InvalidManifest,
    cid_for,
    expected_chunk_lengths,
    parse_manifest,
)
from .db_errors import classify_db_error
from .settings import DatabaseSettings
from .storage_errors import (
    ConflictObject,
    CorruptObject,
    MissingObject,
    StorageError,
    StorageInternalError,
    StorageUnavailable,
)

class _SafePoolLog(logging.Filter):
    """Pool/rollback log messages may contain raw driver diagnostics."""

    def filter(self, record: logging.LogRecord) -> bool:
        record.msg = "storage driver event"
        record.args = ()
        record.exc_info = None
        record.exc_text = None
        record.stack_info = None
        return True


for _logger_name in ("psycopg.pool", "psycopg"):
    logging.getLogger(_logger_name).addFilter(_SafePoolLog())


class Storage(Protocol):
    """Typed operations used by the node; no SQL or transaction leaks out.

    ``read_*`` return the exact stored bytes and raise ``MissingObject`` only
    for a genuine absence. ``write_block``/``write_manifest`` store validated
    bytes and return the CID; ``accept_manifest`` additionally requires every
    referenced chunk and publishes manifest and acceptance in one transaction.
    ``open``/``close`` manage only resources owned by the storage instance.
    """

    def read_block(self, cid: str) -> bytes: ...

    def read_manifest(self, cid: str) -> bytes: ...

    def write_block(self, data: bytes) -> str: ...

    def write_manifest(self, raw: bytes) -> str: ...

    def accept_manifest(self, raw: bytes) -> str: ...

    def health(self) -> None: ...

    def open(self) -> None: ...

    def close(self) -> None: ...


CID_PATTERN = r"^[0-9a-f]{64}$"
SCHEMA = "ipfs"
TABLE_LIMITS = {"blocks": 262_144, "manifests": 16_384}
TABLE_CONSTRAINTS = {
    "blocks": ("blocks_pkey", "blocks_cid_format", "blocks_data_size"),
    "manifests": ("manifests_pkey", "manifests_cid_format", "manifests_data_size"),
}


def _normalized(definition: str) -> str:
    return " ".join(definition.split())


def verify_reliability_settings(connection: psycopg.Connection) -> None:
    """Reject a server whose durability settings were weakened."""
    expected = {
        "fsync": "on",
        "full_page_writes": "on",
        "synchronous_commit": None,
        "default_transaction_read_only": "off",
    }
    for name, value in expected.items():
        actual = connection.execute(f"SHOW {name}").fetchone()[0]
        if value is not None and actual != value:
            raise StorageInternalError(f"unsafe database setting: {name}")
        if value is None and actual == "off":
            raise StorageInternalError(f"unsafe database setting: {name}")


def _schema_owner(connection: psycopg.Connection) -> str:
    row = connection.execute(
        "SELECT pg_get_userbyid(nspowner) FROM pg_namespace WHERE nspname = %s",
        (SCHEMA,),
    ).fetchone()
    if row is None:
        raise StorageInternalError("storage schema is missing")
    return str(row[0])


def _relation_names(connection: psycopg.Connection) -> list[str]:
    rows = connection.execute(
        "SELECT c.relname FROM pg_class c "
        "JOIN pg_namespace n ON n.oid = c.relnamespace "
        "WHERE n.nspname = %s AND c.relkind IN ('r','p','v','m','S','f') "
        "ORDER BY c.relname",
        (SCHEMA,),
    ).fetchall()
    return [str(row[0]) for row in rows]


def _create_table(
    connection: psycopg.Connection,
    table: str,
    limit: int,
) -> None:
    pkey, cid_check, size_check = TABLE_CONSTRAINTS[table]
    statement = sql.SQL(
        "CREATE TABLE {table} ("
        "cid text NOT NULL, "
        "data bytea NOT NULL, "
        "CONSTRAINT {pkey} PRIMARY KEY (cid), "
        "CONSTRAINT {cid_check} CHECK (cid ~ {cid_pattern}), "
        "CONSTRAINT {size_check} CHECK (octet_length(data) <= {limit}))"
    ).format(
        table=sql.Identifier(SCHEMA, table),
        pkey=sql.Identifier(pkey),
        cid_check=sql.Identifier(cid_check),
        cid_pattern=sql.Literal(CID_PATTERN),
        size_check=sql.Identifier(size_check),
        limit=sql.Literal(limit),
    )
    connection.execute(statement)


def _verify_table(connection: psycopg.Connection, table: str, limit: int) -> None:
    pkey, cid_check, size_check = TABLE_CONSTRAINTS[table]
    qualified = f"{SCHEMA}.{table}"
    owner = connection.execute(
        "SELECT pg_get_userbyid(relowner) FROM pg_class WHERE oid = to_regclass(%s)",
        (qualified,),
    ).fetchone()
    current_user = connection.execute("SELECT current_user").fetchone()[0]
    if owner is None or owner[0] != current_user:
        raise StorageInternalError(f"table {qualified} is not owned by the application role")

    columns = connection.execute(
        "SELECT column_name, data_type, is_nullable "
        "FROM information_schema.columns "
        "WHERE table_schema = %s AND table_name = %s "
        "ORDER BY ordinal_position",
        (SCHEMA, table),
    ).fetchall()
    expected_columns = [("cid", "text", "NO"), ("data", "bytea", "NO")]
    if [tuple(row) for row in columns] != expected_columns:
        raise StorageInternalError(f"table {qualified} has incompatible columns")

    primary = connection.execute(
        "SELECT a.attname FROM pg_index i "
        "JOIN pg_attribute a ON a.attrelid = i.indrelid AND a.attnum = ANY(i.indkey) "
        "WHERE i.indrelid = to_regclass(%s) AND i.indisprimary",
        (qualified,),
    ).fetchall()
    if [str(row[0]) for row in primary] != ["cid"]:
        raise StorageInternalError(f"table {qualified} has an incompatible primary key")

    constraints = connection.execute(
        "SELECT conname, contype, convalidated, pg_get_constraintdef(oid) "
        "FROM pg_constraint WHERE conrelid = to_regclass(%s)",
        (qualified,),
    ).fetchall()
    by_name = {str(row[0]): (str(row[1]), bool(row[2]), _normalized(str(row[3])))
               for row in constraints}
    if set(by_name) != {pkey, cid_check, size_check}:
        raise StorageInternalError(f"table {qualified} has unexpected constraints")
    if by_name[pkey][:2] != ("p", True) or "PRIMARY KEY (cid)" not in by_name[pkey][2]:
        raise StorageInternalError(f"table {qualified} has an incompatible primary key")
    if by_name[cid_check][:2] != ("c", True):
        raise StorageInternalError(f"table {qualified} has an incompatible CID check")
    cid_definition = by_name[cid_check][2]
    if "cid ~" not in cid_definition or "[0-9a-f]{64}" not in cid_definition:
        raise StorageInternalError(f"table {qualified} has an incompatible CID check")
    if by_name[size_check][:2] != ("c", True):
        raise StorageInternalError(f"table {qualified} has an incompatible size check")
    size_definition = by_name[size_check][2]
    if "octet_length(data)" not in size_definition or f"<= {limit}" not in size_definition:
        raise StorageInternalError(f"table {qualified} has an incompatible size check")

    _verify_table_access(connection, qualified)


def _verify_table_access(connection: psycopg.Connection, qualified: str) -> None:
    # PostgreSQL treats a comma-separated privilege list as OR, not AND.
    # Reject even a single missing privilege during startup, not only no access.
    for privilege in ("SELECT", "INSERT", "UPDATE", "DELETE"):
        allowed = connection.execute(
            "SELECT has_table_privilege(current_user, %s, %s)",
            (qualified, privilege),
        ).fetchone()[0]
        if not allowed:
            raise StorageInternalError(f"application role cannot use table {qualified}")


def prepare_schema(
    connection: psycopg.Connection,
    *,
    max_block_bytes: int = TABLE_LIMITS["blocks"],
    max_manifest_bytes: int = TABLE_LIMITS["manifests"],
) -> None:
    """Create both tables once or verify an existing compatible schema.

    Partial, extra or incompatible objects are reported as an internal storage
    error and are never repaired automatically. The whole check runs in one
    transaction, so a failed initial creation leaves no half-schema behind.
    """
    limits = {"blocks": max_block_bytes, "manifests": max_manifest_bytes}
    with connection.transaction():
        owner = _schema_owner(connection)
        current_user = connection.execute("SELECT current_user").fetchone()[0]
        if owner != current_user:
            raise StorageInternalError("storage schema is not owned by the application role")
        relations = _relation_names(connection)
        expected = set(limits)
        if not relations:
            for table in ("blocks", "manifests"):
                _create_table(connection, table, limits[table])
            relations = _relation_names(connection)
        if set(relations) != expected:
            raise StorageInternalError("storage schema is partial or has extra relations")
        for table in ("blocks", "manifests"):
            _verify_table(connection, table, limits[table])


class PostgresStore:
    """PostgreSQL storage contract with a small synchronous connection pool.

    Construction never opens a connection. :meth:`open` performs one checked
    application connection, verifies durability settings and prepares the
    schema, then opens the pool within a single monotonic startup deadline.
    All SQL uses schema-qualified fixed names and bound parameters.
    Statement-timeout recognition relies on the server being started with
    ``lc_messages=C`` (see ``compose.postgres.yaml``): an application role may
    not change ``lc_messages`` on its own connection.
    """

    def __init__(
        self,
        database: DatabaseSettings,
        *,
        max_block_bytes: int = TABLE_LIMITS["blocks"],
        max_manifest_bytes: int = TABLE_LIMITS["manifests"],
    ) -> None:
        self.settings = database
        self.max_block_bytes = max_block_bytes
        self.max_manifest_bytes = max_manifest_bytes
        self._stats_lock = threading.Lock()
        self._reconnect_failures = 0
        self._pool = ConnectionPool(
            self._conninfo(),
            kwargs=self._connect_kwargs(),
            open=False,
            configure=self._configure_connection,
            check=ConnectionPool.check_connection,
            min_size=database.min_size,
            max_size=database.max_size,
            timeout=database.acquire_timeout,
            max_waiting=database.max_waiting,
            reconnect_timeout=database.reconnect_timeout,
            reconnect_failed=self._reconnect_failed,
            max_lifetime=3600.0,
            max_idle=600.0,
            name=database.application_name,
        )

    def _conninfo(self) -> str:
        return psycopg.conninfo.make_conninfo(
            host=self.settings.host,
            port=self.settings.port,
            dbname=self.settings.dbname,
            user=self.settings.user,
            sslmode=self.settings.sslmode,
        )

    def _connect_kwargs(self) -> dict[str, object]:
        options = " ".join(
            (
                f"-c statement_timeout={self.settings.statement_timeout_ms}",
                f"-c lock_timeout={self.settings.lock_timeout_ms}",
                "-c idle_in_transaction_session_timeout="
                f"{self.settings.idle_in_transaction_timeout_ms}",
            )
        )
        return {
            "password": self.settings.password.reveal(),
            "connect_timeout": max(1, int(self.settings.connect_timeout)),
            "application_name": self.settings.application_name,
            "options": options,
            # Autocommit keeps every read outside a transaction and makes the
            # explicit transaction contexts the only place that commits writes.
            "autocommit": True,
        }

    def _configure_connection(self, connection: psycopg.Connection) -> None:
        for name, value in (
            ("statement_timeout", str(self.settings.statement_timeout_ms)),
            ("lock_timeout", str(self.settings.lock_timeout_ms)),
            (
                "idle_in_transaction_session_timeout",
                str(self.settings.idle_in_transaction_timeout_ms),
            ),
            ("application_name", self.settings.application_name),
        ):
            connection.execute("SELECT set_config(%s, %s, false)", (name, value))

    def _reconnect_failed(self, _pool: ConnectionPool) -> None:
        # Diagnostic only: never exit, close or replace the pool here.
        with self._stats_lock:
            self._reconnect_failures += 1

    def _remaining(self, deadline: float) -> float:
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            error = StorageUnavailable("storage startup deadline exceeded")
            error.operation = "startup"
            error.sqlstate = None
            raise error
        return remaining

    def open(self) -> None:
        """Preconnect, verify durability/schema, then open the pool once.

        The preconnection uses the same connect (2 s), statement (1000 ms),
        lock (500 ms) and idle-in-transaction (5000 ms) limits as pool
        connections. Schema creation/verification and the pool start share a
        single monotonic deadline (``startup_timeout``, 10 s by default). On
        any failure, resources opened so far are closed and the original cause
        is preserved as ``__cause__`` of the classified storage error.
        """
        if not self._pool.closed:
            return
        deadline = time.monotonic() + self.settings.startup_timeout
        connection: psycopg.Connection | None = None
        try:
            try:
                connection = psycopg.connect(
                    self._conninfo(), **self._connect_kwargs()
                )
            except Exception as exc:
                raise classify_db_error(
                    exc, operation="startup.connect", connection_previously_healthy=False
                ) from exc
            try:
                self._remaining(deadline)
                self._configure_connection(connection)
                verify_reliability_settings(connection)
                prepare_schema(
                    connection,
                    max_block_bytes=self.max_block_bytes,
                    max_manifest_bytes=self.max_manifest_bytes,
                )
            finally:
                connection.close()
                connection = None
            self._pool.open(wait=True, timeout=self._remaining(deadline))
        except StorageError:
            self._pool.close()
            raise
        except Exception as exc:
            self._pool.close()
            raise classify_db_error(
                exc, operation="startup.pool", connection_previously_healthy=True
            ) from exc
        finally:
            if connection is not None:
                connection.close()

    def close(self) -> None:
        """Close the pool after request workers have finished.

        The store does not wait for in-flight workers and never touches
        externally owned resources. Shutdown order belongs to the application:
        stop accepting work, wait for workers, then call this method.
        """
        self._pool.close()

    @contextmanager
    def _connection(self, operation: str) -> Iterator[psycopg.Connection]:
        healthy = False
        try:
            with self._pool.connection() as connection:
                # Once the pool handed out a checked connection, a bare
                # OperationalError below is a confirmed I/O break. A failure
                # during acquisition stays "unproven" and maps to 500.
                healthy = True
                yield connection
        except StorageError:
            raise
        except Exception as exc:
            raise classify_db_error(
                exc, operation=operation, connection_previously_healthy=healthy
            ) from exc

    @property
    def pool(self) -> ConnectionPool:
        """Public pool for safe ``get_stats`` diagnostics in tests/apps."""
        return self._pool

    def get_stats(self) -> dict[str, int]:
        with self._stats_lock:
            failures = self._reconnect_failures
        return {**self._pool.get_stats(), "reconnect_failures": failures}

    @staticmethod
    def _valid_cid(cid: str) -> None:
        if not isinstance(cid, str) or CID_RE.fullmatch(cid) is None:
            raise MissingObject(str(cid))

    def read_block(self, cid: str) -> bytes:
        self._valid_cid(cid)
        with self._connection("read_block") as connection:
            row = connection.execute(
                "SELECT data FROM ipfs.blocks WHERE cid = %s", (cid,)
            ).fetchone()
        if row is None:
            raise MissingObject(cid)
        data = bytes(row[0])
        if cid_for(data) != cid or len(data) > self.max_block_bytes:
            raise CorruptObject(cid)
        return data

    def read_manifest(self, cid: str) -> bytes:
        self._valid_cid(cid)
        with self._connection("read_manifest") as connection:
            row = connection.execute(
                "SELECT data FROM ipfs.manifests WHERE cid = %s", (cid,)
            ).fetchone()
        if row is None:
            raise MissingObject(cid)
        raw = bytes(row[0])
        if cid_for(raw) != cid or len(raw) > self.max_manifest_bytes:
            raise CorruptObject(cid)
        try:
            parse_manifest(
                raw,
                max_bytes=self.max_manifest_bytes,
                max_chunks=32,
            )
        except InvalidManifest as exc:
            raise CorruptObject(cid) from exc
        return raw

    def _upsert_block(self, connection: psycopg.Connection, cid: str, data: bytes) -> None:
        """Replace or insert one block row inside an open transaction.

        Uses ``ON CONFLICT DO UPDATE`` so the same CID always yields one row
        with the exact bytes; never leaves a partially written object.
        """
        connection.execute(
            "INSERT INTO ipfs.blocks (cid, data) VALUES (%s, %s) "
            "ON CONFLICT (cid) DO UPDATE SET data = EXCLUDED.data",
            (cid, psycopg.Binary(data)),
        )

    def _upsert_manifest(self, connection: psycopg.Connection, cid: str, raw: bytes) -> None:
        """Replace or insert one manifest row inside an open transaction."""
        connection.execute(
            "INSERT INTO ipfs.manifests (cid, data) VALUES (%s, %s) "
            "ON CONFLICT (cid) DO UPDATE SET data = EXCLUDED.data",
            (cid, psycopg.Binary(raw)),
        )

    def write_block(self, data: bytes) -> str:
        """Store one block in its own transaction and return its CID.

        Transactional boundary: the bytes are validated, the CID is computed,
        then a single ``INSERT ... ON CONFLICT DO UPDATE`` runs inside
        ``connection.transaction()``. On commit the row is visible to every
        connection. An error before commit rolls back; a connection loss
        during commit has an unknown outcome and is never reported as success.
        No partially written row is exposed. Identical bytes always
        produce the same CID and one row.
        """
        if len(data) > self.max_block_bytes:
            raise ValueError("block exceeds size limit")
        cid = cid_for(data)
        with self._connection("write_block") as connection:
            with connection.transaction():
                self._upsert_block(connection, cid, data)
        return cid

    def write_manifest(self, raw: bytes) -> str:
        """Store validated manifest bytes without requiring any chunks.

        Unlike :meth:`accept_manifest`, this does not check that referenced
        chunks exist. It is used for lazy caching: a manifest may be saved
        before its chunks arrive, and objects confirmed earlier remain
        readable even if a later manifest accept fails. There is no atomicity
        across a whole file: blocks and manifest commit independently.
        """
        parse_manifest(
            raw,
            max_bytes=self.max_manifest_bytes,
            max_chunks=32,
        )
        cid = cid_for(raw)
        with self._connection("write_manifest") as connection:
            with connection.transaction():
                self._upsert_manifest(connection, cid, raw)
        return cid

    def accept_manifest(self, raw: bytes) -> str:
        """Atomically require every chunk, then publish the manifest.

        In one transaction (no re-acquisition of the pool): read all unique
        referenced chunks with a single ``SELECT ... WHERE cid = ANY(...)``,
        verify CID and length for every manifest position,
        then upsert the manifest. A missing, damaged or wrongly sized chunk
        raises :class:`ConflictObject` before commit and leaves the previous
        manifest untouched. The commit boundary is the exit of
        ``connection.transaction()`` — nothing is visible until then.
        """
        manifest = parse_manifest(
            raw,
            max_bytes=self.max_manifest_bytes,
            max_chunks=32,
        )
        cid = cid_for(raw)
        unique = list(dict.fromkeys(manifest["chunks"]))
        lengths = expected_chunk_lengths(manifest)
        with self._connection("accept_manifest") as connection:
            with connection.transaction():
                rows = connection.execute(
                    "SELECT cid, data FROM ipfs.blocks WHERE cid = ANY(%s)",
                    (unique,),
                ).fetchall()
                found = {str(row[0]): bytes(row[1]) for row in rows}
                for chunk_cid, length in zip(manifest["chunks"], lengths):
                    block = found.get(chunk_cid)
                    if block is None:
                        raise ConflictObject(f"missing chunk {chunk_cid}")
                    if len(block) != length:
                        raise ConflictObject(f"wrong length for chunk {chunk_cid}")
                    if cid_for(block) != chunk_cid:
                        raise ConflictObject(f"corrupt chunk {chunk_cid}")
                self._upsert_manifest(connection, cid, raw)
        return cid

    def health(self) -> None:
        """Probe SELECT access to both tables under the application role.

        Acquires a pooled connection, runs zero-row SELECTs against
        ``ipfs.blocks`` and ``ipfs.manifests``, then releases the connection.
        Does not contact the peer, does not write trial objects, and does not
        leave a transaction open (autocommit).
        """
        with self._connection("health") as connection:
            connection.execute("SELECT 1 FROM ipfs.blocks LIMIT 0").fetchone()
            connection.execute("SELECT 1 FROM ipfs.manifests LIMIT 0").fetchone()

    def __repr__(self) -> str:
        return (
            "PostgresStore("
            f"host={self.settings.host!r}, dbname={self.settings.dbname!r}, "
            f"user={self.settings.user!r}, closed={self._pool.closed})"
        )
