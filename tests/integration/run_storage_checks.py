"""Real PostgreSQL checks for group 3: schema, pool, settings and classifier.

The script runs inside a one-off application container attached to the
isolated PostgreSQL stand network. Passwords are read only from mounted files;
nothing secret is accepted in argv, printed or written to the repository.

Example (host):

    docker run --rm --network <project>_default \
      -v "$PWD:/work:ro" \
      -v "$SECRETS:/run/secrets:ro" \
      -e PYTHONPATH=/work/src \
      --entrypoint /app/.venv/bin/python \
      simplified-ipfs-storage:0.1.0 /work/tests/integration/run_storage_checks.py \
      --host postgres1 --admin-user ipfs_admin1 \
      --admin-password-file /run/secrets/postgres1_admin_password \
      --app-user ipfs_node1 \
      --app-password-file /run/secrets/postgres1_app_password
"""

from __future__ import annotations

import argparse
import json
import secrets
import sys
import traceback

import psycopg

from ipfs_node.content import cid_for, serialize_manifest
from ipfs_node.db_errors import classify_db_error
from ipfs_node.settings import DatabaseSettings, Secret, read_secret_file
from ipfs_node.storage import (
    CID_PATTERN,
    PostgresStore,
    prepare_schema,
    verify_reliability_settings,
)
from ipfs_node.storage_errors import (
    ConflictObject,
    StorageInternalError,
    StorageUnavailable,
)


def admin_connection(host: str, user: str, password: Secret, dbname: str) -> psycopg.Connection:
    return psycopg.connect(
        host=host,
        port=5432,
        dbname=dbname,
        user=user,
        password=password.reveal(),
        sslmode="disable",
        autocommit=True,
        connect_timeout=3,
        application_name="ipfs-group3-admin",
    )


def admin_db(admin: psycopg.Connection, dbname: str) -> psycopg.Connection:
    return admin_connection(admin.info.host, admin.info.user, Secret(admin.info.password), dbname)


def create_test_database(admin: psycopg.Connection, name: str, app_user: str) -> None:
    admin.execute(f'CREATE DATABASE "{name}"')
    admin.execute(f'GRANT CONNECT ON DATABASE "{name}" TO "{app_user}"')
    with admin_db(admin, name) as connection:
        connection.execute(f'CREATE SCHEMA ipfs AUTHORIZATION "{app_user}"')


def drop_test_database(admin: psycopg.Connection, name: str) -> None:
    admin.execute(f'DROP DATABASE IF EXISTS "{name}" WITH (FORCE)')


def database_settings(
    host: str,
    dbname: str,
    user: str,
    password: Secret,
    *,
    application_name: str,
    startup_timeout: float = 10.0,
) -> DatabaseSettings:
    return DatabaseSettings(
        host=host,
        dbname=dbname,
        user=user,
        password=password,
        application_name=application_name,
        startup_timeout=startup_timeout,
    )


def table_names(connection: psycopg.Connection) -> list[str]:
    return [
        row[0]
        for row in connection.execute(
            "SELECT c.relname FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace "
            "WHERE n.nspname = 'ipfs' AND c.relkind = 'r' ORDER BY c.relname"
        ).fetchall()
    ]


def constraint_facts(connection: psycopg.Connection) -> dict[str, object]:
    result: dict[str, object] = {}
    for table in ("blocks", "manifests"):
        rows = connection.execute(
            "SELECT conname, contype, convalidated, pg_get_constraintdef(oid) "
            "FROM pg_constraint WHERE conrelid = to_regclass(%s) ORDER BY conname",
            (f"ipfs.{table}",),
        ).fetchall()
        result[table] = [list(row) for row in rows]
        result[f"{table}_columns"] = [
            list(row)
            for row in connection.execute(
                "SELECT column_name, data_type, is_nullable "
                "FROM information_schema.columns "
                "WHERE table_schema = 'ipfs' AND table_name = %s "
                "ORDER BY ordinal_position",
                (table,),
            ).fetchall()
        ]
    return result


def session_facts(store: PostgresStore) -> dict[str, object]:
    with store.pool.connection() as connection:
        settings = {
            name: connection.execute(
                "SELECT setting, unit FROM pg_settings WHERE name = %s", (name,)
            ).fetchone()
            for name in (
                "statement_timeout",
                "lock_timeout",
                "idle_in_transaction_session_timeout",
            )
        }
        application_name = connection.execute(
            "SELECT current_setting('application_name')"
        ).fetchone()[0]
        return {
            "statement_timeout": settings["statement_timeout"][0],
            "statement_timeout_unit": settings["statement_timeout"][1],
            "lock_timeout": settings["lock_timeout"][0],
            "lock_timeout_unit": settings["lock_timeout"][1],
            "idle_in_transaction_session_timeout":
                settings["idle_in_transaction_session_timeout"][0],
            "idle_in_transaction_session_timeout_unit":
                settings["idle_in_transaction_session_timeout"][1],
            "application_name": application_name,
            "autocommit": connection.autocommit,
        }


def reliability_facts(connection: psycopg.Connection) -> dict[str, str]:
    return {
        name: connection.execute(f"SHOW {name}").fetchone()[0]
        for name in (
            "fsync",
            "full_page_writes",
            "synchronous_commit",
            "default_transaction_read_only",
        )
    }


def idle_in_transaction(connection: psycopg.Connection, application_name: str) -> int:
    return int(
        connection.execute(
            "SELECT count(*) FROM pg_stat_activity "
            "WHERE application_name = %s AND state LIKE 'idle in transaction%%'",
            (application_name,),
        ).fetchone()[0]
    )


def check_empty_schema(
    host: str,
    admin: psycopg.Connection,
    app_user: str,
    app_password: Secret,
    application_name: str,
) -> dict[str, object]:
    name = "ipfs_g3_empty_" + secrets.token_hex(4)
    create_test_database(admin, name, app_user)
    store = PostgresStore(
        database_settings(host, name, app_user, app_password,
                          application_name=application_name)
    )
    try:
        store.open()
        with admin_db(admin, name) as db:
            facts = {
                "tables": table_names(db),
                "constraints": constraint_facts(db),
                "reliability": reliability_facts(db),
                "idle_in_transaction": idle_in_transaction(db, application_name),
                "table_rights": {
                    table: db.execute(
                        "SELECT has_table_privilege(%s, %s, 'SELECT,INSERT,UPDATE,DELETE')",
                        (app_user, f"ipfs.{table}"),
                    ).fetchone()[0]
                    for table in ("blocks", "manifests")
                },
            }
            assert facts["tables"] == ["blocks", "manifests"], facts["tables"]
            for table, limit in (("blocks", 262_144), ("manifests", 16_384)):
                rows = facts["constraints"][table]
                names = {row[0] for row in rows}
                assert names == {
                    f"{table}_pkey", f"{table}_cid_format", f"{table}_data_size"
                }, names
                assert all(row[2] for row in rows), rows
                definitions = {row[0]: row[3] for row in rows}
                assert "PRIMARY KEY (cid)" in definitions[f"{table}_pkey"]
                assert CID_PATTERN in definitions[f"{table}_cid_format"]
                assert f"<= {limit}" in definitions[f"{table}_data_size"]
                assert facts["constraints"][f"{table}_columns"] == [
                    ["cid", "text", "NO"],
                    ["data", "bytea", "NO"],
                ]
                assert facts["table_rights"][table] is True
            assert facts["reliability"]["fsync"] == "on"
            assert facts["reliability"]["full_page_writes"] == "on"
            assert facts["reliability"]["synchronous_commit"] != "off"
            assert facts["reliability"]["default_transaction_read_only"] == "off"
        facts["session"] = session_facts(store)
        assert facts["session"]["statement_timeout"] == "1000"
        assert facts["session"]["statement_timeout_unit"] == "ms"
        assert facts["session"]["lock_timeout"] == "500"
        assert facts["session"]["lock_timeout_unit"] == "ms"
        assert facts["session"]["idle_in_transaction_session_timeout"] == "5000"
        assert facts["session"]["idle_in_transaction_session_timeout_unit"] == "ms"
        assert facts["session"]["application_name"] == application_name
        assert facts["session"]["autocommit"] is True
        assert facts["idle_in_transaction"] == 0

        data = b"empty-schema-block"
        cid = store.write_block(data)
        assert store.read_block(cid) == data
        store.health()
        facts["roundtrip"] = True
        facts["pool"] = store.get_stats()
        return facts
    finally:
        store.close()
        drop_test_database(admin, name)


def check_compatible_reopen(
    host: str,
    admin: psycopg.Connection,
    app_user: str,
    app_password: Secret,
    application_name: str,
) -> dict[str, object]:
    name = "ipfs_g3_reopen_" + secrets.token_hex(4)
    create_test_database(admin, name, app_user)
    database = database_settings(host, name, app_user, app_password,
                                 application_name=application_name)
    first = PostgresStore(database)
    second = PostgresStore(database)
    try:
        first.open()
        data = b"persisted-across-reopen"
        cid = first.write_block(data)
        first.close()
        second.open()
        assert second.read_block(cid) == data
        with second.pool.connection() as connection:
            prepare_schema(connection)
        assert second.read_block(cid) == data
        with admin_db(admin, name) as db:
            rows = db.execute("SELECT count(*) FROM ipfs.blocks").fetchone()[0]
        return {"persisted": True, "reprepare": "compatible", "rows": rows}
    finally:
        first.close()
        second.close()
        drop_test_database(admin, name)


def check_partial_schema(
    host: str,
    admin: psycopg.Connection,
    app_user: str,
    app_password: Secret,
    application_name: str,
) -> dict[str, object]:
    name = "ipfs_g3_partial_" + secrets.token_hex(4)
    create_test_database(admin, name, app_user)
    try:
        with admin_db(admin, name) as db:
            db.execute(
                "CREATE TABLE ipfs.blocks ("
                "cid text NOT NULL, data bytea NOT NULL, "
                "CONSTRAINT blocks_pkey PRIMARY KEY (cid), "
                "CONSTRAINT blocks_cid_format CHECK (cid ~ '^[0-9a-f]{64}$'), "
                "CONSTRAINT blocks_data_size CHECK (octet_length(data) <= 262144))",
            )
            db.execute("INSERT INTO ipfs.blocks VALUES (%s, %s)", ("a" * 64, b"kept"))
        store = PostgresStore(
            database_settings(host, name, app_user, app_password,
                              application_name=application_name, startup_timeout=3)
        )
        try:
            with_error = False
            try:
                store.open()
            except StorageInternalError:
                with_error = True
            assert with_error
            with admin_db(admin, name) as db:
                tables = table_names(db)
                kept = db.execute(
                    "SELECT data FROM ipfs.blocks WHERE cid = %s", ("a" * 64,)
                ).fetchone()[0]
            assert tables == ["blocks"], tables
            assert bytes(kept) == b"kept"
            assert store.pool.closed is True
            return {"partial_rejected": True, "tables": tables,
                    "kept": kept.decode(), "pool_closed": True}
        finally:
            store.close()
    finally:
        drop_test_database(admin, name)


def check_incompatible_schema(
    host: str,
    admin: psycopg.Connection,
    app_user: str,
    app_password: Secret,
    application_name: str,
) -> dict[str, object]:
    name = "ipfs_g3_bad_" + secrets.token_hex(4)
    create_test_database(admin, name, app_user)
    try:
        with admin_db(admin, name) as db:
            db.execute(
                "CREATE TABLE ipfs.blocks (cid text PRIMARY KEY, data text NOT NULL)"
            )
            db.execute(
                "CREATE TABLE ipfs.manifests ("
                "cid text NOT NULL, data bytea NOT NULL, "
                "CONSTRAINT manifests_pkey PRIMARY KEY (cid), "
                "CONSTRAINT manifests_cid_format CHECK (cid ~ '^[0-9a-f]{64}$'), "
                "CONSTRAINT manifests_data_size CHECK (octet_length(data) <= 16384))",
            )
            db.execute("INSERT INTO ipfs.blocks VALUES (%s, 'text')", ("b" * 64,))
        store = PostgresStore(
            database_settings(host, name, app_user, app_password,
                              application_name=application_name, startup_timeout=3)
        )
        try:
            with_error = False
            try:
                store.open()
            except StorageInternalError:
                with_error = True
            assert with_error
            with admin_db(admin, name) as db:
                rows = db.execute("SELECT count(*) FROM ipfs.blocks").fetchone()[0]
            assert rows == 1
            return {"incompatible_rejected": True, "rows_preserved": rows,
                    "pool_closed": store.pool.closed}
        finally:
            store.close()
    finally:
        drop_test_database(admin, name)


def check_failed_creation_rolls_back(
    host: str,
    admin: psycopg.Connection,
    app_user: str,
    app_password: Secret,
    application_name: str,
) -> dict[str, object]:
    name = "ipfs_g3_rollback_" + secrets.token_hex(4)
    create_test_database(admin, name, app_user)
    try:
        with admin_db(admin, name) as db:
            db.execute(
                "CREATE FUNCTION public.block_manifests() RETURNS event_trigger "
                "LANGUAGE plpgsql AS $$ DECLARE cmd record; BEGIN "
                "FOR cmd IN SELECT * FROM pg_event_trigger_ddl_commands() LOOP "
                "IF cmd.object_identity LIKE '%manifests' THEN "
                "RAISE EXCEPTION 'blocked manifests'; END IF; END LOOP; END $$"
            )
            db.execute(
                "CREATE EVENT TRIGGER block_manifests ON ddl_command_end "
                "WHEN TAG IN ('CREATE TABLE') EXECUTE FUNCTION public.block_manifests()"
            )
        store = PostgresStore(
            database_settings(host, name, app_user, app_password,
                              application_name=application_name, startup_timeout=5)
        )
        try:
            with_error = False
            try:
                store.open()
            except StorageInternalError:
                with_error = True
            assert with_error
            with admin_db(admin, name) as db:
                after_failure = table_names(db)
            assert after_failure == [], after_failure
            assert store.pool.closed is True
        finally:
            store.close()
        with admin_db(admin, name) as db:
            db.execute("DROP EVENT TRIGGER block_manifests")
            db.execute("DROP FUNCTION public.block_manifests()")
        recovered = PostgresStore(
            database_settings(host, name, app_user, app_password,
                              application_name=application_name)
        )
        try:
            recovered.open()
            with admin_db(admin, name) as db:
                after_recovery = table_names(db)
            assert after_recovery == ["blocks", "manifests"]
            return {
                "rolled_back": True,
                "after_failure": after_failure,
                "after_recovery": after_recovery,
            }
        finally:
            recovered.close()
    finally:
        drop_test_database(admin, name)


def check_bad_credentials_close_pool(
    host: str,
    admin: psycopg.Connection,
    app_user: str,
    application_name: str,
) -> dict[str, object]:
    name = "ipfs_g3_badcreds_" + secrets.token_hex(4)
    create_test_database(admin, name, app_user)
    try:
        store = PostgresStore(
            database_settings(host, name, app_user, Secret("w" * 40),
                              application_name=application_name, startup_timeout=5)
        )
        with_error = False
        try:
            store.open()
        except StorageInternalError:
            with_error = True
        assert with_error
        assert store.pool.closed is True
        return {"rejected": True, "pool_closed": True}
    finally:
        drop_test_database(admin, name)


def check_timeouts_and_permissions(
    host: str,
    admin: psycopg.Connection,
    app_user: str,
    app_password: Secret,
    application_name: str,
) -> dict[str, object]:
    name = "ipfs_g3_errors_" + secrets.token_hex(4)
    create_test_database(admin, name, app_user)
    store = PostgresStore(
        database_settings(host, name, app_user, app_password,
                          application_name=application_name)
    )
    try:
        store.open()
        data = b"locked-row"
        cid = store.write_block(data)

        # A second connection holds the row lock; the store's 500 ms lock
        # timeout turns the resulting 55P03 into a transient 503 condition.
        with store.pool.connection() as blocker:
            blocker.execute("BEGIN")
            blocker.execute("UPDATE ipfs.blocks SET data = data WHERE cid = %s", (cid,))
            try:
                lock_error = None
                try:
                    store.write_block(data)
                except StorageUnavailable as exc:
                    lock_error = exc
                assert lock_error is not None
                assert lock_error.sqlstate == "55P03"
            finally:
                blocker.rollback()
        assert store.read_block(cid) == data

        # The configured 1000 ms statement timeout must be recognisable as our
        # own timeout because the server runs with lc_messages=C.
        with store.pool.connection() as connection:
            statement_error = None
            try:
                connection.execute("SELECT pg_sleep(3)")
            except Exception as exc:  # noqa: BLE001 - real driver exception under test
                statement_error = classify_db_error(
                    exc, operation="smoke.statement_timeout",
                    connection_previously_healthy=True,
                )
            assert isinstance(statement_error, StorageUnavailable), statement_error
            assert statement_error.sqlstate == "57014"

        # Revoke table privileges in this disposable database and verify the
        # real permission failure is internal, not a transient unavailability.
        with admin_db(admin, name) as db:
            db.execute(f'REVOKE ALL ON ipfs.blocks FROM "{app_user}"')
        permission_error = None
        try:
            store.read_block(cid)
        except StorageInternalError as exc:
            permission_error = exc
        assert permission_error is not None
        assert permission_error.sqlstate == "42501"
        with admin_db(admin, name) as db:
            db.execute(
                f'GRANT SELECT, INSERT, UPDATE, DELETE ON ipfs.blocks TO "{app_user}"'
            )
        assert store.read_block(cid) == data

        # Closed pool is an internal lifecycle error, never a transient 503.
        store.close()
        closed_error = None
        try:
            store.health()
        except StorageInternalError as exc:
            closed_error = exc
        assert closed_error is not None
        return {
            "lock_timeout": "55P03",
            "statement_timeout": "57014",
            "permission": "42501",
            "pool_closed": "internal",
        }
    finally:
        store.close()
        drop_test_database(admin, name)


def check_manifest_contract(store: PostgresStore) -> dict[str, object]:
    first = b"A" * 262_144
    second = b"B" * 17
    raw = serialize_manifest([cid_for(first), cid_for(second)], 262_161)
    missing = False
    try:
        store.accept_manifest(raw)
    except ConflictObject:
        missing = True
    assert missing
    store.write_block(first)
    store.write_block(second)
    cid = store.accept_manifest(raw)
    assert store.read_manifest(cid) == raw
    empty = serialize_manifest([], 0)
    empty_cid = store.accept_manifest(empty)
    assert store.read_manifest(empty_cid) == empty
    return {"missing_rejected": True, "accepted": True, "empty_accepted": True}


def check_rollback_on_error(
    host: str,
    admin: psycopg.Connection,
    app_user: str,
    app_password: Secret,
    application_name: str,
) -> dict[str, object]:
    """An error inside a write transaction must roll back and leave no row."""
    name = "ipfs_g4_rollback_" + secrets.token_hex(4)
    create_test_database(admin, name, app_user)
    store = PostgresStore(
        database_settings(host, name, app_user, app_password,
                          application_name=application_name)
    )
    try:
        store.open()
        data = b"rollback-target"
        cid = store.write_block(data)
        assert store.read_block(cid) == data

        # Direct SQL: begin, insert, force an error, roll back — the row must
        # not survive. Uses the application role so privileges match the store.
        with store.pool.connection() as connection:
            connection.execute("BEGIN")
            connection.execute(
                "INSERT INTO ipfs.blocks (cid, data) VALUES (%s, %s)",
                ("c" * 64, psycopg.Binary(b"should-vanish")),
            )
            rollbacked = False
            try:
                connection.execute("SELECT 1 / 0")
            except Exception:
                rollbacked = True
            connection.execute("ROLLBACK")
        assert rollbacked, "expected the forced SQL error"
        with store.pool.connection() as connection:
            row = connection.execute(
                "SELECT data FROM ipfs.blocks WHERE cid = %s", ("c" * 64,)
            ).fetchone()
        assert row is None, "rolled-back row must not be visible"

        # The connection that survived the error must still work, and a
        # previously committed object must remain readable.
        assert store.read_block(cid) == data
        return {"rolled_back": True, "connection_usable": True,
                "committed_preserved": True}
    finally:
        store.close()
        drop_test_database(admin, name)


def check_backend_termination(
    host: str,
    admin: psycopg.Connection,
    app_user: str,
    app_password: Secret,
    application_name: str,
) -> dict[str, object]:
    """Terminating a backend session must not break subsequent connections."""
    name = "ipfs_g4_term_" + secrets.token_hex(4)
    create_test_database(admin, name, app_user)
    store = PostgresStore(
        database_settings(host, name, app_user, app_password,
                          application_name=application_name)
    )
    try:
        store.open()
        data = b"survives-termination"
        cid = store.write_block(data)
        assert store.read_block(cid) == data

        # Find the backend PID of an application-role session and terminate it.
        with admin_db(admin, name) as db:
            rows = db.execute(
                "SELECT pid FROM pg_stat_activity "
                "WHERE usename = %s AND state = 'idle' "
                "ORDER BY pid DESC LIMIT 1",
                (app_user,),
            ).fetchall()
        assert rows, "expected an idle application backend to terminate"
        pid = int(rows[0][0])
        with admin_db(admin, name) as db:
            db.execute(f"SELECT pg_terminate_backend({pid})")

        # A new connection from the pool must work immediately after
        # termination, and committed data must still be readable.
        assert store.read_block(cid) == data
        new_cid = store.write_block(b"after-termination")
        assert store.read_block(new_cid) == b"after-termination"
        return {"terminated_pid": pid, "post_termination_read": True,
                "post_termination_write": True}
    finally:
        store.close()
        drop_test_database(admin, name)


def check_commit_visibility(
    host: str,
    admin: psycopg.Connection,
    app_user: str,
    app_password: Secret,
    application_name: str,
) -> dict[str, object]:
    """Committed data must be visible through a separate connection."""
    name = "ipfs_g4_visibility_" + secrets.token_hex(4)
    create_test_database(admin, name, app_user)
    store = PostgresStore(
        database_settings(host, name, app_user, app_password,
                          application_name=application_name)
    )
    try:
        store.open()
        data = b"visibility-check"
        cid = store.write_block(data)

        # A separate connection (not the store's pool) must read the committed
        # row with exact bytes.
        with admin_db(admin, name) as db:
            row = db.execute(
                "SELECT data FROM ipfs.blocks WHERE cid = %s", (cid,)
            ).fetchone()
        assert row is not None
        assert bytes(row[0]) == data

        # Same for a manifest accepted through the store.
        first = b"A" * 100
        raw = serialize_manifest([cid_for(first)], len(first))
        store.write_block(first)
        manifest_cid = store.accept_manifest(raw)
        with admin_db(admin, name) as db:
            row = db.execute(
                "SELECT data FROM ipfs.manifests WHERE cid = %s",
                (manifest_cid,),
            ).fetchone()
        assert row is not None
        assert bytes(row[0]) == raw
        return {"block_visible": True, "manifest_visible": True}
    finally:
        store.close()
        drop_test_database(admin, name)


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--host", required=True)
    parser.add_argument("--admin-user", required=True)
    parser.add_argument("--admin-password-file", required=True)
    parser.add_argument("--app-user", required=True)
    parser.add_argument("--app-password-file", required=True)
    parser.add_argument("--application-name", default="ipfs-group3-test")
    args = parser.parse_args()

    admin_password = read_secret_file(args.admin_password_file)
    app_password = read_secret_file(args.app_password_file)
    results: list[dict[str, object]] = []

    def record(name: str, **facts: object) -> None:
        results.append({"check": name, **facts})
        print(json.dumps(results[-1]), flush=True)

    admin = admin_connection(args.host, args.admin_user, admin_password, "postgres")
    try:
        record("empty_schema", **check_empty_schema(
            args.host, admin, args.app_user, app_password, args.application_name
        ))
        record("compatible_reopen", **check_compatible_reopen(
            args.host, admin, args.app_user, app_password, args.application_name
        ))
        record("partial_schema", **check_partial_schema(
            args.host, admin, args.app_user, app_password, args.application_name
        ))
        record("incompatible_schema", **check_incompatible_schema(
            args.host, admin, args.app_user, app_password, args.application_name
        ))
        record("failed_creation_rollback", **check_failed_creation_rolls_back(
            args.host, admin, args.app_user, app_password, args.application_name
        ))
        record("bad_credentials", **check_bad_credentials_close_pool(
            args.host, admin, args.app_user, args.application_name
        ))
        record("timeouts_and_permissions", **check_timeouts_and_permissions(
            args.host, admin, args.app_user, app_password, args.application_name
        ))
        record("rollback_on_error", **check_rollback_on_error(
            args.host, admin, args.app_user, app_password, args.application_name
        ))
        record("backend_termination", **check_backend_termination(
            args.host, admin, args.app_user, app_password, args.application_name
        ))
        record("commit_visibility", **check_commit_visibility(
            args.host, admin, args.app_user, app_password, args.application_name
        ))

        name = "ipfs_g3_smoke_" + secrets.token_hex(4)
        create_test_database(admin, name, args.app_user)
        store = PostgresStore(
            database_settings(args.host, name, args.app_user, app_password,
                              application_name=args.application_name)
        )
        try:
            store.open()
            record("manifest_contract", **check_manifest_contract(store))
            with admin_db(admin, name) as db:
                verify_reliability_settings(db)
                blocked = idle_in_transaction(db, args.application_name)
            record("pool_state", pool_closed=store.pool.closed,
                   stats=store.get_stats(),
                   reliability_verified=True, idle_in_transaction=blocked)
        finally:
            store.close()
            drop_test_database(admin, name)

        print("STORAGE_CHECKS_OK", flush=True)
        return 0
    except Exception:
        traceback.print_exc()
        return 1
    finally:
        admin.close()


if __name__ == "__main__":
    sys.exit(main())
