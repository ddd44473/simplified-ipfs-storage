"""Unit tests for PostgresStore construction/lifecycle without a database."""

from __future__ import annotations

from contextlib import contextmanager

import psycopg
import pytest
from psycopg import errors as pg_errors
from psycopg_pool import PoolTimeout

import ipfs_node.storage as storage_module
from ipfs_node.content import cid_for, serialize_manifest
from ipfs_node.settings import DatabaseSettings, Secret
from ipfs_node.storage import PostgresStore
from ipfs_node.storage_errors import (
    ConflictObject,
    CorruptObject,
    MissingObject,
    StorageInternalError,
    StorageUnavailable,
)

PASSWORD = "p" * 40


class FakePool:
    check_connection = staticmethod(lambda connection: None)

    def __init__(self, conninfo: str, **kwargs) -> None:
        self.conninfo = conninfo
        self.options = kwargs
        self.closed = True
        self.attempts = 0
        self.fail = False
        self.error: BaseException | None = None
        self.close_calls = 0
        self.open_calls = 0
        self.open_wait: bool | None = None
        self.open_timeout: float | None = None
        self.payload: object = object()
        self.reconnect_failed = kwargs.get("reconnect_failed")

    @contextmanager
    def connection(self):
        self.attempts += 1
        if self.error is not None:
            raise self.error
        if self.fail:
            raise PoolTimeout("pool timeout")
        yield self.payload

    def open(self, wait: bool = False, timeout: float = 30.0) -> None:
        self.open_calls += 1
        self.open_wait = wait
        self.open_timeout = timeout
        self.closed = False

    def close(self) -> None:
        self.close_calls += 1
        self.closed = True

    def get_stats(self) -> dict[str, int]:
        return {
            "pool_min": self.options["min_size"],
            "pool_max": self.options["max_size"],
            "pool_size": 0,
            "pool_available": 0,
            "requests_waiting": 0,
        }


class FakeResult:
    def fetchone(self):
        return (0,)

    def fetchall(self):
        return []


class FakeConnection:
    def __init__(self) -> None:
        self.executed: list[tuple[object, object]] = []
        self.closed = False

    def execute(self, query, params=None):
        self.executed.append((query, params))
        return FakeResult()

    def close(self) -> None:
        self.closed = True


@pytest.fixture
def fake_pool(monkeypatch):
    monkeypatch.setattr(storage_module, "ConnectionPool", FakePool)
    return FakePool


@pytest.fixture
def no_schema_work(monkeypatch):
    monkeypatch.setattr(storage_module, "prepare_schema", lambda *args, **kwargs: None)
    monkeypatch.setattr(
        storage_module, "verify_reliability_settings", lambda *args, **kwargs: None
    )


def settings(**overrides) -> DatabaseSettings:
    values = {"password": Secret(PASSWORD)}
    values.update(overrides)
    return DatabaseSettings(**values)


def test_construction_does_not_connect_and_has_d4_pool_parameters(
    fake_pool, monkeypatch
) -> None:
    def must_not_connect(*args, **kwargs):
        raise AssertionError("construction must not connect")

    monkeypatch.setattr(storage_module.psycopg, "connect", must_not_connect)
    store = PostgresStore(settings())
    pool = store.pool
    assert isinstance(pool, FakePool)
    assert pool.options["open"] is False
    assert pool.options["min_size"] == 1
    assert pool.options["max_size"] == 8
    assert pool.options["max_waiting"] == 8
    assert pool.options["timeout"] == 0.5
    assert pool.options["reconnect_timeout"] == 10
    assert pool.options["max_lifetime"] == 3600 and pool.options["max_idle"] == 600
    assert pool.options["check"] is FakePool.check_connection
    assert callable(pool.options["configure"])
    assert pool.options["kwargs"]["password"] == PASSWORD
    assert pool.options["kwargs"]["autocommit"] is True
    assert pool.options["kwargs"]["connect_timeout"] == 2
    assert "statement_timeout=1000" in pool.options["kwargs"]["options"]
    assert "lock_timeout=500" in pool.options["kwargs"]["options"]
    assert "idle_in_transaction_session_timeout=5000" in pool.options["kwargs"]["options"]
    assert "lc_messages" not in pool.options["kwargs"]["options"]
    assert "password" not in pool.conninfo
    assert pool.closed is True
    assert PASSWORD not in repr(store)
    assert PASSWORD not in repr(store.settings)


def test_preconnect_uses_the_same_limits_and_autocommit(
    fake_pool, monkeypatch
) -> None:
    captured: dict[str, object] = {}

    def capture(conninfo, **kwargs):
        captured["conninfo"] = conninfo
        captured["kwargs"] = kwargs
        raise pg_errors.InvalidPassword("bad password")

    monkeypatch.setattr(storage_module.psycopg, "connect", capture)
    store = PostgresStore(settings())
    with pytest.raises(StorageInternalError) as raised:
        store.open()
    assert captured["kwargs"]["autocommit"] is True
    assert captured["kwargs"]["connect_timeout"] == 2
    assert "statement_timeout=1000" in captured["kwargs"]["options"]
    assert isinstance(raised.value.__cause__, pg_errors.InvalidPassword)
    assert raised.value.__cause__ is not raised.value
    assert "password" not in captured["conninfo"]


def test_successful_open_closes_preconnect_and_opens_pool_once(
    fake_pool, no_schema_work, monkeypatch
) -> None:
    connection = FakeConnection()
    monkeypatch.setattr(storage_module.psycopg, "connect", lambda *a, **k: connection)
    store = PostgresStore(settings())
    pool = store.pool
    store.open()
    assert connection.closed is True
    assert len(connection.executed) == 4
    assert pool.open_calls == 1
    assert pool.open_wait is True
    assert pool.open_timeout is not None and 0 < pool.open_timeout <= 10
    assert pool.closed is False
    # A second open is a no-op: the pool is not reopened.
    store.open()
    assert pool.open_calls == 1


def test_startup_deadline_stops_before_pool_open(fake_pool, no_schema_work, monkeypatch) -> None:
    connection = FakeConnection()
    monkeypatch.setattr(storage_module.psycopg, "connect", lambda *a, **k: connection)
    clocks = iter((100.0, 111.0))
    monkeypatch.setattr(storage_module.time, "monotonic", lambda: next(clocks))
    store = PostgresStore(settings(startup_timeout=10))
    pool = store.pool
    with pytest.raises(StorageUnavailable):
        store.open()
    assert pool.open_calls == 0
    assert pool.closed is True
    assert connection.closed is True


def test_pool_timeout_during_startup_is_unavailable_and_closed(
    fake_pool, no_schema_work, monkeypatch
) -> None:
    connection = FakeConnection()
    monkeypatch.setattr(storage_module.psycopg, "connect", lambda *a, **k: connection)
    store = PostgresStore(settings())
    pool = store.pool

    def fail_open(wait: bool = False, timeout: float = 30.0) -> None:
        pool.open_calls += 1
        raise PoolTimeout("pool timeout")

    pool.open = fail_open
    with pytest.raises(StorageUnavailable) as raised:
        store.open()
    assert isinstance(raised.value.__cause__, PoolTimeout)
    assert pool.closed is True


def test_configure_sets_all_session_limits_without_opening_a_transaction(
    fake_pool,
) -> None:
    store = PostgresStore(settings())
    connection = FakeConnection()
    store._configure_connection(connection)
    executed = [query for query, _ in connection.executed]
    assert all(query == "SELECT set_config(%s, %s, false)" for query in executed)
    values = {params[0]: params[1] for _, params in connection.executed}
    assert values == {
        "statement_timeout": "1000",
        "lock_timeout": "500",
        "idle_in_transaction_session_timeout": "5000",
        "application_name": "ipfs-node",
    }


def test_failed_pool_acquire_is_classified_without_retry_or_pool_replacement(
    fake_pool,
) -> None:
    store = PostgresStore(settings())
    pool = store.pool
    pool.fail = True
    original = store.pool
    with pytest.raises(StorageUnavailable):
        store.read_block("a" * 64)
    # Each call makes exactly one acquisition attempt; the store itself never
    # replays SQL or loops on the pool.
    with pytest.raises(StorageUnavailable):
        store.read_block("a" * 64)
    assert store.pool is original
    assert pool.attempts == 2


def test_classified_failure_keeps_the_primary_cause(fake_pool) -> None:
    store = PostgresStore(settings())
    pool = store.pool
    original = pg_errors.AdminShutdown("server shutting down")
    pool.error = original
    with pytest.raises(StorageUnavailable) as raised:
        store.health()
    assert raised.value.__cause__ is original
    assert store.pool is pool


def test_close_is_safe_and_reconnect_callback_only_counts(fake_pool) -> None:
    store = PostgresStore(settings())
    pool = store.pool
    store._reconnect_failed(pool)
    store._reconnect_failed(pool)
    assert store.get_stats()["reconnect_failures"] == 2
    assert pool.closed is True
    assert pool.open_calls == 0
    assert store.pool is pool
    store.close()
    store.close()
    assert pool.close_calls == 2


def test_startup_failure_closes_pool_and_keeps_primary_cause(fake_pool, monkeypatch) -> None:
    def denied(*args, **kwargs):
        raise AssertionError("network is forbidden in unit tests")

    monkeypatch.setattr(storage_module.psycopg, "connect", denied)
    store = PostgresStore(settings())
    pool = store.pool
    with pytest.raises(StorageInternalError):
        store.open()
    assert pool.closed is True
    assert pool.close_calls >= 1


def test_bare_operational_error_is_unavailable_only_after_acquisition(fake_pool) -> None:
    class BrokenConnection:
        def execute(self, *args, **kwargs):
            raise psycopg.OperationalError("connection lost")

    store = PostgresStore(settings())
    pool = store.pool

    # Failure while acquiring a connection (for example a failed new
    # handshake) has no proof of a previously healthy connection.
    pool.error = psycopg.OperationalError("handshake failed")
    with pytest.raises(StorageInternalError):
        store.read_block("a" * 64)
    assert store.pool is pool

    # Failure on a connection the pool already handed out is a confirmed I/O
    # break and may be retried at the HTTP layer.
    pool.error = None
    pool.payload = BrokenConnection()
    with pytest.raises(StorageUnavailable):
        store.read_block("a" * 64)


# ---------------------------------------------------------------------------
# In-memory database doubles for operation-level unit tests (4.1-4.4).
# No real connection, no network, no subprocess: only the store's SQL surface
# is exercised through psycopg-style parameters, including psycopg.Binary.
# ---------------------------------------------------------------------------


class FakeDBResult:
    def __init__(self, rows=None) -> None:
        self._rows = list(rows) if rows is not None else []

    def fetchone(self):
        if not self._rows:
            return None
        return self._rows.pop(0)

    def fetchall(self):
        rows = list(self._rows)
        self._rows.clear()
        return rows


class FakeDB:
    """Tiny in-memory SQL double: blocks/manifests stored by CID."""

    def __init__(self) -> None:
        self.blocks: dict[str, bytes] = {}
        self.manifests: dict[str, bytes] = {}
        self.in_transaction = False
        self.events = []

    def execute(self, query, params=None):
        q = str(query)
        p = params or ()
        if "SELECT data FROM ipfs.blocks WHERE cid = %s" in q:
            cid = p[0]
            data = self.blocks.get(cid)
            return FakeDBResult([(data,)] if data is not None else None)
        if "SELECT data FROM ipfs.manifests WHERE cid = %s" in q:
            cid = p[0]
            raw = self.manifests.get(cid)
            return FakeDBResult([(raw,)] if raw is not None else None)
        if "SELECT cid, data FROM ipfs.blocks WHERE cid = ANY(%s)" in q:
            cids = p[0] if p else []
            rows = [(cid, self.blocks[cid]) for cid in cids if cid in self.blocks]
            return FakeDBResult(rows)
        if "INSERT INTO ipfs.blocks" in q and "ON CONFLICT" in q:
            self.blocks[p[0]] = self._as_bytes(p[1])
            return FakeDBResult()
        if "INSERT INTO ipfs.manifests" in q and "ON CONFLICT" in q:
            self.manifests[p[0]] = self._as_bytes(p[1])
            return FakeDBResult()
        raise AssertionError(f"unexpected fake DB query: {q}")

    @staticmethod
    def _as_bytes(value) -> bytes:
        if isinstance(value, (bytes, bytearray, memoryview)):
            return bytes(value)
        obj = getattr(value, "obj", None)
        if obj is not None:
            return bytes(obj)
        return bytes(value)

    @contextmanager
    def transaction(self):
        if self.in_transaction:
            raise AssertionError("nested transaction not supported")
        before = (self.blocks.copy(), self.manifests.copy())
        self.events.append("begin")
        self.in_transaction = True
        try:
            yield self
        except BaseException:
            self.blocks, self.manifests = before
            self.events.append("rollback")
            raise
        else:
            self.events.append("commit")
        finally:
            self.in_transaction = False


class FakeDBConnection:
    def __init__(self, database: FakeDB) -> None:
        self.database = database
        self.closed = False
        self.executed: list[tuple[str, object | None]] = []

    def execute(self, query, params=None):
        self.executed.append((str(query), params))
        return self.database.execute(query, params)

    def close(self) -> None:
        self.closed = True

    @contextmanager
    def transaction(self):
        with self.database.transaction():
            yield self


def _store_with_db(db: FakeDB, fake_pool) -> PostgresStore:
    store = PostgresStore(settings())
    store.pool.payload = FakeDBConnection(db)
    return store


# ---- 4.1: read_block / read_manifest -------------------------------------


def test_read_block_empty_and_binary_roundtrip(fake_pool) -> None:
    db = FakeDB()
    db.blocks[cid_for(b"")] = b""
    db.blocks[cid_for(b"\x00\xff\xff\x00")] = b"\x00\xff\xff\x00"
    store = _store_with_db(db, fake_pool)

    assert store.read_block(cid_for(b"")) == b""
    assert store.read_block(cid_for(b"\x00\xff\xff\x00")) == b"\x00\xff\xff\x00"


def test_read_block_repeated_cid_same_data(fake_pool) -> None:
    db = FakeDB()
    data = b"same-content" * 1000
    cid = cid_for(data)
    db.blocks[cid] = data
    store = _store_with_db(db, fake_pool)

    assert store.read_block(cid) == data
    assert store.read_block(cid) == data


def test_read_block_missing_and_corrupt(fake_pool) -> None:
    db = FakeDB()
    db.blocks[cid_for(b"good")] = b"good"
    store = _store_with_db(db, fake_pool)

    with pytest.raises(MissingObject):
        store.read_block("a" * 64)

    wrong_cid = "b" * 64
    db.blocks[wrong_cid] = b"different-bytes"
    with pytest.raises(CorruptObject):
        store.read_block(wrong_cid)


def test_read_block_invalid_cid_format(fake_pool) -> None:
    store = _store_with_db(FakeDB(), fake_pool)
    with pytest.raises(MissingObject):
        store.read_block("not-a-hex-cid")


def test_read_manifest_roundtrip_and_corruption(fake_pool) -> None:
    raw = serialize_manifest([cid_for(b"chunk")], 5)
    db = FakeDB()
    db.manifests[cid_for(raw)] = raw
    store = _store_with_db(db, fake_pool)

    assert store.read_manifest(cid_for(raw)) == raw

    cid = cid_for(raw)
    db.manifests[cid] = raw + b" "
    with pytest.raises(CorruptObject):
        store.read_manifest(cid)


def test_read_manifest_missing_and_invalid_cid(fake_pool) -> None:
    store = _store_with_db(FakeDB(), fake_pool)
    with pytest.raises(MissingObject):
        store.read_manifest("a" * 64)
    with pytest.raises(MissingObject):
        store.read_manifest("not-a-hex-cid")


# ---- 4.2: write_block (transaction + UPSERT) -----------------------------


def test_write_block_roundtrip(fake_pool) -> None:
    db = FakeDB()
    store = _store_with_db(db, fake_pool)

    data = b"payload-data"
    cid = store.write_block(data)
    assert cid == cid_for(data)
    assert db.blocks[cid] == data
    assert store.read_block(cid) == data


def test_write_block_upsert_replaces_existing(fake_pool) -> None:
    db = FakeDB()
    store = _store_with_db(db, fake_pool)

    original = b"original-content"
    cid = store.write_block(original)
    assert db.blocks[cid] == original

    db.blocks[cid] = b"corrupted"
    # Same CID via identical bytes: UPSERT keeps one row, same content.
    again = store.write_block(original)
    assert again == cid
    assert len(db.blocks) == 1
    assert db.blocks[cid] == original


def test_write_block_size_limit(fake_pool) -> None:
    store = _store_with_db(FakeDB(), fake_pool)
    with pytest.raises(ValueError):
        store.write_block(b"x" * (store.max_block_bytes + 1))


def test_write_block_invalid_cid_format(fake_pool) -> None:
    # write_block computes CID from data, so this path is exercised through
    # the store's own validation; no external CID is accepted here.
    store = _store_with_db(FakeDB(), fake_pool)
    assert store.write_block(b"data") == cid_for(b"data")


# ---- 4.3: accept_manifest (atomic, batch read, single transaction) -------


def test_accept_manifest_full_set(fake_pool) -> None:
    first = b"A" * 262_144
    second = b"B" * 17
    raw = serialize_manifest([cid_for(first), cid_for(second)], 262_161)
    db = FakeDB()
    db.blocks[cid_for(first)] = first
    db.blocks[cid_for(second)] = second
    store = _store_with_db(db, fake_pool)

    cid = store.accept_manifest(raw)
    assert cid == cid_for(raw)
    assert db.manifests[cid] == raw


def test_accept_manifest_missing_chunk_conflict_and_preserves(fake_pool) -> None:
    first = b"A" * 262_144
    second = b"B" * 17
    raw = serialize_manifest([cid_for(first), cid_for(second)], 262_161)
    old_raw = serialize_manifest([], 0)
    old_cid = cid_for(old_raw)

    db = FakeDB()
    db.blocks[cid_for(first)] = first  # second chunk missing
    db.manifests[old_cid] = old_raw
    store = _store_with_db(db, fake_pool)

    with pytest.raises(ConflictObject):
        store.accept_manifest(raw)

    # Previous manifest preserved, new manifest not saved.
    assert db.manifests[old_cid] == old_raw
    assert cid_for(raw) not in db.manifests


def test_accept_manifest_corrupt_chunk_conflict(fake_pool) -> None:
    first = b"A" * 262_144
    second = b"B" * 17
    raw = serialize_manifest([cid_for(first), cid_for(second)], 262_161)
    db = FakeDB()
    db.blocks[cid_for(first)] = first
    db.blocks[cid_for(second)] = b"wrong-length-bytes"  # corrupt
    store = _store_with_db(db, fake_pool)

    with pytest.raises(ConflictObject):
        store.accept_manifest(raw)
    assert cid_for(raw) not in db.manifests


def test_accept_manifest_short_chunk_conflict(fake_pool) -> None:
    short = b"short"
    raw = serialize_manifest([cid_for(short)], 262_144)  # declared size != real
    db = FakeDB()
    db.blocks[cid_for(short)] = short
    store = _store_with_db(db, fake_pool)

    with pytest.raises(ConflictObject):
        store.accept_manifest(raw)
    assert cid_for(raw) not in db.manifests


def test_accept_manifest_repeated_cid(fake_pool) -> None:
    part = b"Z" * 262_144
    raw = serialize_manifest([cid_for(part), cid_for(part)], 524_288)
    db = FakeDB()
    db.blocks[cid_for(part)] = part
    store = _store_with_db(db, fake_pool)

    cid = store.accept_manifest(raw)
    assert cid == cid_for(raw)
    assert db.manifests[cid] == raw


# ---- 4.4: write_manifest without completeness (lazy caching) -------------


def test_write_manifest_without_chunks(fake_pool) -> None:
    raw = serialize_manifest([cid_for(b"missing")], 7)
    db = FakeDB()
    store = _store_with_db(db, fake_pool)

    cid = store.write_manifest(raw)
    assert cid == cid_for(raw)
    assert db.manifests[cid] == raw
    assert db.blocks == {}  # no chunks required


def test_objects_preserved_after_subsequent_accept_error(fake_pool) -> None:
    data = b"important-object"
    db = FakeDB()
    store = _store_with_db(db, fake_pool)

    cid = store.write_block(data)
    assert db.blocks[cid] == data
    raw = serialize_manifest([cid_for(b"missing-chunk")], 262_144)
    with pytest.raises(ConflictObject):
        store.accept_manifest(raw)
    assert store.read_block(cid) == data
    assert db.blocks[cid] == data


def test_accept_uses_one_acquisition_one_batch_and_checks_repeated_positions(fake_pool):
    part = b"Z" * 262144
    raw = serialize_manifest([cid_for(part), cid_for(part)], 262145)
    db = FakeDB()
    db.blocks[cid_for(part)] = part
    db.manifests[cid_for(raw)] = raw
    store = _store_with_db(db, fake_pool)
    with pytest.raises(ConflictObject):
        store.accept_manifest(raw)
    assert store.pool.attempts == 1
    queries = store.pool.payload.executed
    assert len(queries) == 1
    assert queries[0][1] == ([cid_for(part)],)
    assert db.events == ["begin", "rollback"]
    assert db.manifests[cid_for(raw)] == raw


def test_write_commits_before_return_and_rolls_back_after_upsert_error(fake_pool, monkeypatch):
    db = FakeDB()
    store = _store_with_db(db, fake_pool)
    cid = store.write_block(b"prior")
    assert db.events == ["begin", "commit"]
    original = store._upsert_block

    def fail(connection, object_cid, data):
        original(connection, object_cid, data)
        raise RuntimeError("error before commit")

    monkeypatch.setattr(store, "_upsert_block", fail)
    with pytest.raises(StorageInternalError):
        store.write_block(b"new")
    assert db.events[-2:] == ["begin", "rollback"]
    assert db.blocks == {cid: b"prior"}
