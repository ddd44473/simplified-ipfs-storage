"""Group 4 checks on real PostgreSQL, including a killed writer before commit.

Run through run_group3_storage.py --group 4. All fault injection is test-only:
hooks wrap store UPSERTs, never driver internals, and target a fresh database.
"""

from __future__ import annotations

import argparse
import concurrent.futures
import json
import secrets
import subprocess
import sys
import threading
import time

from ipfs_node.content import assemble, cid_for, parse_manifest, serialize_manifest
from ipfs_node.settings import DatabaseSettings, Secret, read_secret_file
from ipfs_node.storage import PostgresStore
from ipfs_node.storage_errors import (
    ConflictObject, CorruptObject, MissingObject, StorageInternalError, StorageUnavailable,
)
from run_storage_checks import admin_connection, admin_db, create_test_database


def expect(error, function, *args):
    try:
        function(*args)
    except error:
        return
    raise AssertionError(f"expected {error.__name__}")


def crash_writer() -> None:
    config = json.loads(sys.stdin.readline())
    config["password"] = Secret(config["password"])

    class Writer(PostgresStore):
        def _upsert_block(self, connection, cid, data):
            super()._upsert_block(connection, cid, data)
            print(json.dumps({"pid": connection.info.backend_pid}), flush=True)
            # Parent kills this process while its INSERT is still uncommitted.
            if not sys.stdin.readline():
                raise RuntimeError("parent closed the control pipe")

    store = Writer(DatabaseSettings(**config))
    store.open()
    store.write_block(b"group4-crash-uncommitted")


def wait_absent_session(db, pid: int) -> None:
    deadline = time.monotonic() + 10
    while time.monotonic() < deadline:
        if db.execute("SELECT 1 FROM pg_stat_activity WHERE pid = %s", (pid,)).fetchone() is None:
            return
        time.sleep(0.02)
    raise AssertionError("dead writer session remained")


def check(store, db, config):
    def row(table, cid):
        assert table in ("blocks", "manifests")
        result = db.execute(f"SELECT data FROM ipfs.{table} WHERE cid = %s", (cid,)).fetchone()
        return None if result is None else bytes(result[0])

    def clean():
        assert db.execute(
            "SELECT count(*) FROM pg_stat_activity WHERE datname=current_database() "
            "AND state LIKE 'idle in transaction%%'"
        ).fetchone()[0] == 0

    # 4.1: exact SQL bytes, fixed control CID, binary and empty file.
    assert store.write_block(b"abc") == "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
    binary = bytes(range(256)) * 1024
    for data in (b"", b"abc", binary):
        cid = store.write_block(data)
        assert store.read_block(cid) == row("blocks", cid) == data
        assert store.write_block(data) == cid
    empty = serialize_manifest([], 0)
    assert store.accept_manifest(empty) == cid_for(empty)
    assert store.read_manifest(cid_for(empty)) == row("manifests", cid_for(empty)) == empty
    assert assemble(parse_manifest(empty), {}) == b""
    for method in (store.read_block, store.read_manifest):
        expect(MissingObject, method, "f" * 64)
    for table, read in (("blocks", store.read_block), ("manifests", store.read_manifest)):
        db.execute(f"INSERT INTO ipfs.{table} VALUES (%s, %s)", ("e" * 64, b"wrong"))
        expect(CorruptObject, read, "e" * 64)
    noncanonical = empty + b"\n"
    db.execute("INSERT INTO ipfs.manifests VALUES (%s, %s)", (cid_for(noncanonical), noncanonical))
    expect(CorruptObject, store.read_manifest, cid_for(noncanonical))
    clean()
    print(json.dumps({"check": "exact_bytes", "binary_bytes": len(binary), "empty_file": True,
                      "control_cid": True, "missing_and_corrupt": True}), flush=True)

    # 4.2: true concurrent UPSERTs on the same corrupted row.
    target = b"group4-concurrent" * 10000
    cid = cid_for(target)
    db.execute("INSERT INTO ipfs.blocks VALUES (%s, %s)", (cid, b"damaged"))
    barrier = threading.Barrier(4)

    def write(_):
        barrier.wait(timeout=5)
        return [store.write_block(target) for _ in range(5)]

    observations = []
    with concurrent.futures.ThreadPoolExecutor(4) as executor:
        futures = [executor.submit(write, i) for i in range(4)]
        while not all(f.done() for f in futures):
            observations.append(row("blocks", cid))
        assert all(f.result(timeout=10) == [cid] * 5 for f in futures)
    assert observations and all(value in (b"damaged", target) for value in observations)
    assert row("blocks", cid) == target
    assert db.execute("SELECT count(*) FROM ipfs.blocks WHERE cid=%s", (cid,)).fetchone()[0] == 1
    # Repair manifest too, not just blocks.
    db.execute("UPDATE ipfs.manifests SET data=%s WHERE cid=%s", (b"damaged", cid_for(empty)))
    assert store.write_manifest(empty) == cid_for(empty)
    assert row("manifests", cid_for(empty)) == empty
    clean()
    print(json.dumps({"check": "concurrent_upsert", "writers": 4, "writes": 20,
                      "reader_observations": len(observations), "rows": 1, "repair": True}), flush=True)

    # 4.3/4.4: repeated positions, missing/corrupt/short chunks, existing
    # manifest preserved on every conflict, lazy manifest stored before chunks.
    part = b"R" * 262144
    tail = b"tail"
    raw = serialize_manifest([cid_for(part), cid_for(part), cid_for(tail)], 524292)
    manifest_cid = store.write_manifest(raw)
    assert row("manifests", manifest_cid) == raw
    expect(ConflictObject, store.accept_manifest, raw)
    assert row("manifests", manifest_cid) == raw
    store.write_block(part)
    store.write_block(tail)
    for replacement in (None, b"evil", b"tiny"):
        if replacement is None:
            db.execute("DELETE FROM ipfs.blocks WHERE cid=%s", (cid_for(part),))
        else:
            db.execute(
                "INSERT INTO ipfs.blocks VALUES (%s,%s) ON CONFLICT(cid) DO UPDATE SET data=EXCLUDED.data",
                (cid_for(part), replacement if replacement == b"tiny" else b"S" * 262144),
            )
        expect(ConflictObject, store.accept_manifest, raw)
        assert row("manifests", manifest_cid) == raw
    store.write_block(part)
    assert store.accept_manifest(raw) == manifest_cid
    assert assemble(parse_manifest(raw), {cid_for(part): part, cid_for(tail): tail}) == part + part + tail
    # Same CID appearing in full and short positions must be checked twice.
    contradictory = serialize_manifest([cid_for(part), cid_for(part)], 262145)
    expect(ConflictObject, store.accept_manifest, contradictory)
    assert row("manifests", cid_for(contradictory)) is None
    short = b"short"
    store.write_block(short)
    expect(ConflictObject, store.accept_manifest, serialize_manifest([cid_for(short)], 262144))
    clean()
    print(json.dumps({"check": "manifest_positions", "lazy_before_chunks": True,
                      "repeated_cid": True, "all_conflicts_preserve": True}), flush=True)

    # Actual store call, after INSERT and before transaction exit: inspect with
    # an independent reader, then force an application error or kill backend.
    for mode in ("error", "terminate"):
        entered, release = threading.Event(), threading.Event()
        state = {}
        payload = ("group4-before-commit-" + mode).encode()
        fresh = cid_for(payload)

        class PausedStore(PostgresStore):
            def _upsert_block(self, connection, object_cid, data):
                super()._upsert_block(connection, object_cid, data)
                if data != payload:
                    return
                state["pid"] = connection.info.backend_pid
                entered.set()
                if not release.wait(5):
                    raise RuntimeError("test control deadline")
                if mode == "error":
                    raise RuntimeError("test failure after INSERT")
                connection.execute("SELECT 1")

        paused = PausedStore(store.settings)
        paused.open()
        try:
            with concurrent.futures.ThreadPoolExecutor(1) as executor:
                future = executor.submit(paused.write_block, payload)
                try:
                    assert entered.wait(5)
                    assert row("blocks", fresh) is None
                    if mode == "terminate":
                        assert db.execute("SELECT pg_terminate_backend(%s)", (state["pid"],)).fetchone()[0]
                finally:
                    release.set()
                error = StorageInternalError if mode == "error" else StorageUnavailable
                expect(error, future.result, 10)
            assert row("blocks", fresh) is None
            assert paused.read_block(cid) == target
            assert paused.write_block(b"usable-" + mode.encode())
        finally:
            paused.close()
        clean()
        print(json.dumps({"check": "before_commit_" + mode, "invisible_before": True,
                          "absent_after": True, "previous_commit_preserved": True,
                          "next_connection_usable": True}), flush=True)

    # Real process crash while a store INSERT is uncommitted. Secrets travel
    # only via stdin, not argv, environment, filesystem artifacts or stdout.
    child = subprocess.Popen(
        [sys.executable, __file__, "--crash-writer"],
        stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
    )
    try:
        child.stdin.write(json.dumps(config) + "\n")
        child.stdin.flush()
        # Bound stdout readiness without sleep-based fault timing.
        import select
        assert select.select([child.stdout], [], [], 10)[0], "writer did not reach INSERT"
        facts = json.loads(child.stdout.readline())
        fresh = cid_for(b"group4-crash-uncommitted")
        assert row("blocks", fresh) is None
        child.kill()
        assert child.wait(timeout=10) == -9
        wait_absent_session(db, facts["pid"])
        assert row("blocks", fresh) is None
        assert store.read_block(cid) == target
        assert store.write_block(b"after-process-crash")
        clean()
    finally:
        if child.poll() is None:
            child.kill()
            child.wait(timeout=10)
        for stream in (child.stdin, child.stdout, child.stderr):
            stream.close()
    print(json.dumps({"check": "writer_process_crash", "signal": "SIGKILL",
                      "before_commit": True, "backend_gone": True, "uncommitted_absent": True,
                      "previous_commit_preserved": True, "idle_transactions": 0}), flush=True)


def main():
    if sys.argv[1:] == ["--crash-writer"]:
        crash_writer()
        return
    parser = argparse.ArgumentParser()
    for name in ("host", "admin-user", "admin-password-file", "app-user", "app-password-file"):
        parser.add_argument("--" + name, required=True)
    args = parser.parse_args()
    password = read_secret_file(args.app_password_file)
    name = "ipfs_g4_" + secrets.token_hex(4)
    with admin_connection(args.host, args.admin_user, read_secret_file(args.admin_password_file), "postgres") as admin:
        create_test_database(admin, name, args.app_user)
        settings = DatabaseSettings(host=args.host, dbname=name, user=args.app_user,
                                    password=password, application_name="ipfs-group4-test")
        store = PostgresStore(settings)
        try:
            store.open()
            with admin_db(admin, name) as db:
                check(store, db, {"host": args.host, "dbname": name, "user": args.app_user,
                                 "password": password.reveal(), "application_name": "ipfs-group4-crash"})
        finally:
            store.close()
        # Retain this database too, so object rows can be inspected afterwards.
    print("TRANSACTION_CHECKS_OK", flush=True)


if __name__ == "__main__":
    main()
