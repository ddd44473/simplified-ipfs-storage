"""Unit tests for the database error classifier (D7)."""

from __future__ import annotations

from types import SimpleNamespace

import psycopg
from psycopg import errors as pg_errors
from psycopg_pool import PoolClosed, PoolTimeout, TooManyRequests

from ipfs_node.db_errors import classify_db_error, safe_diagnostics
from ipfs_node.storage_errors import StorageInternalError, StorageUnavailable


class CanceledWithMessage(pg_errors.QueryCanceled):
    def __init__(self, message: str) -> None:
        super().__init__("query canceled")
        self._diagnostic = SimpleNamespace(message_primary=message)

    @property
    def diag(self):
        return self._diagnostic


def classify(exc, *, healthy: bool = False):
    return classify_db_error(
        exc, operation="test-operation", connection_previously_healthy=healthy
    )


def test_pool_timeout_and_too_many_requests_are_unavailable() -> None:
    for exc in (PoolTimeout("pool"), TooManyRequests("queue")):
        result = classify(exc)
        assert isinstance(result, StorageUnavailable)
        assert result.operation == "test-operation"


def test_pool_closed_is_internal_during_normal_operation() -> None:
    assert isinstance(classify(PoolClosed("closed"), healthy=True), StorageInternalError)


def test_connection_timeout_is_unavailable() -> None:
    assert isinstance(classify(pg_errors.ConnectionTimeout("timeout")), StorageUnavailable)


def test_admin_shutdown_crash_and_connect_now_are_unavailable() -> None:
    for exc in (
        pg_errors.AdminShutdown("shutdown"),
        pg_errors.CrashShutdown("crash"),
        pg_errors.CannotConnectNow("starting"),
        pg_errors.TooManyConnections("too many"),
    ):
        result = classify(exc, healthy=True)
        assert isinstance(result, StorageUnavailable), exc
        assert result.sqlstate == exc.sqlstate


def test_connection_class_sqlstates_are_unavailable() -> None:
    for cls in (
        pg_errors.ConnectionException,
        pg_errors.ConnectionFailure,
        pg_errors.ConnectionDoesNotExist,
        pg_errors.SqlclientUnableToEstablishSqlconnection,
    ):
        exc = cls("connection")
        assert isinstance(classify(exc, healthy=True), StorageUnavailable), cls


def test_other_connection_rejection_is_not_treated_as_transient() -> None:
    # 08004 means the server rejected the connection; it is not one of the
    # confirmed I/O-loss states in D7.
    exc = pg_errors.SqlserverRejectedEstablishmentOfSqlconnection("rejected")
    assert isinstance(classify(exc, healthy=True), StorageInternalError)


def test_lock_not_available_is_unavailable() -> None:
    assert isinstance(classify(pg_errors.LockNotAvailable("lock")), StorageUnavailable)


def test_statement_timeout_is_unavailable_but_external_cancel_is_internal() -> None:
    timeout = CanceledWithMessage("canceling statement due to statement timeout")
    external = CanceledWithMessage("canceling statement due to user request")
    assert isinstance(classify(timeout), StorageUnavailable)
    assert isinstance(classify(external), StorageInternalError)
    # No structured primary message is not enough to prove our timeout.
    assert isinstance(classify(pg_errors.QueryCanceled("canceled")), StorageInternalError)


def test_internal_conditions_are_not_generic_unavailable() -> None:
    for exc in (
        pg_errors.InsufficientPrivilege("denied"),
        pg_errors.SyntaxError("syntax"),
        pg_errors.IntegrityError("integrity"),
        pg_errors.DiskFull("disk"),
        pg_errors.UndefinedTable("missing"),
        ValueError("unknown"),
    ):
        assert isinstance(classify(exc), StorageInternalError), exc


def test_bare_operational_error_needs_a_previously_healthy_connection() -> None:
    assert isinstance(classify(psycopg.OperationalError("failed")), StorageInternalError)
    assert isinstance(
        classify(psycopg.OperationalError("broken"), healthy=True), StorageUnavailable
    )
    assert isinstance(
        classify(psycopg.InterfaceError("broken"), healthy=True), StorageUnavailable
    )
    assert isinstance(
        classify(psycopg.InterfaceError("broken"), healthy=False), StorageInternalError
    )


def test_errors_and_diagnostics_do_not_include_driver_text_or_sql() -> None:
    exc = pg_errors.SyntaxError('password=top-secret SQL "SELECT secret"')
    result = classify(exc, healthy=False)
    assert "top-secret" not in str(result)
    assert "SELECT" not in str(result)
    result.operation = "write_block"
    result.sqlstate = exc.sqlstate
    diagnostics = safe_diagnostics(result)
    assert diagnostics == {
        "operation": "write_block", "class": "StorageInternalError", "sqlstate": "42601"
    }
    assert "top-secret" not in repr(diagnostics)
