"""Translate driver and pool failures into storage-level errors.

The classifier deliberately uses exception types, SQLSTATE and structured
diagnostics. It never forwards driver messages, SQL or connection strings to
callers, and it never treats every ``OperationalError`` as a transient 503.
"""

from __future__ import annotations

from typing import Any

import psycopg
from psycopg import errors as pg_errors
from psycopg_pool import PoolClosed, PoolTimeout, TooManyRequests

from .storage_errors import StorageInternalError, StorageUnavailable

CONNECTION_STATES = frozenset({"08000", "08001", "08003", "08006", "08007"})
UNAVAILABLE_STATES = CONNECTION_STATES | frozenset(
    {
        "57P01",  # admin_shutdown
        "57P02",  # crash_shutdown
        "57P03",  # cannot_connect_now
        "53300",  # too_many_connections
    }
)
STATEMENT_TIMEOUT_MESSAGE = "canceling statement due to statement timeout"


def _primary_message(exc: BaseException) -> str:
    diagnostic = getattr(exc, "diag", None)
    value = getattr(diagnostic, "message_primary", None)
    return value if isinstance(value, str) else ""


def _unavailable(operation: str, exc: BaseException) -> StorageUnavailable:
    error = StorageUnavailable("storage unavailable")
    error.operation = operation
    error.sqlstate = getattr(exc, "sqlstate", None)
    return error


def _internal(operation: str, exc: BaseException) -> StorageInternalError:
    error = StorageInternalError("storage internal error")
    error.operation = operation
    error.sqlstate = getattr(exc, "sqlstate", None)
    return error


def classify_db_error(
    exc: BaseException,
    *,
    operation: str,
    connection_previously_healthy: bool = False,
) -> StorageInternalError | StorageUnavailable:
    """Return a safe storage error for one database failure.

    ``connection_previously_healthy`` is true only when the failure happened on
    a connection that the pool had already checked. A bare ``OperationalError``
    with no SQLSTATE is treated as an I/O break only in that case; a failed new
    handshake without structured cause remains an internal error.
    """
    sqlstate = getattr(exc, "sqlstate", None)

    if isinstance(exc, (PoolTimeout, TooManyRequests)):
        return _unavailable(operation, exc)
    if isinstance(exc, PoolClosed):
        return _internal(operation, exc)
    if isinstance(exc, pg_errors.ConnectionTimeout):
        return _unavailable(operation, exc)

    if sqlstate in UNAVAILABLE_STATES:
        return _unavailable(operation, exc)
    if sqlstate == "55P03":
        # LockNotAvailable. The session always has a finite lock_timeout.
        return _unavailable(operation, exc)
    if sqlstate == "57014":
        # QueryCanceled covers both statement timeout and external cancel.
        # Only the exact structured server message proves our timeout.
        if _primary_message(exc) == STATEMENT_TIMEOUT_MESSAGE:
            return _unavailable(operation, exc)
        return _internal(operation, exc)

    if (
        connection_previously_healthy
        and sqlstate is None
        and isinstance(exc, (psycopg.OperationalError, psycopg.InterfaceError))
    ):
        return _unavailable(operation, exc)

    return _internal(operation, exc)


def safe_diagnostics(error: BaseException) -> dict[str, Any]:
    """Allowlisted fields for logs; never includes SQL or driver messages."""
    return {
        "operation": getattr(error, "operation", None),
        "class": type(error).__name__,
        "sqlstate": getattr(error, "sqlstate", None),
    }
