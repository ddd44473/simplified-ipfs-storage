"""Negative proof that unit tests cannot reach a real database or network."""

from __future__ import annotations

import socket

import psycopg
import pytest
from psycopg_pool import ConnectionPool


def test_psycopg_entry_points_are_denied_before_any_io() -> None:
    with pytest.raises(AssertionError):
        psycopg.connect("host=127.0.0.1 dbname=ipfs")
    with pytest.raises(AssertionError):
        psycopg.Connection.connect("host=127.0.0.1 dbname=ipfs")
    with pytest.raises(AssertionError):
        psycopg.AsyncConnection.connect("host=127.0.0.1 dbname=ipfs")


def test_python_socket_connections_are_denied() -> None:
    with socket.socket() as connection:
        with pytest.raises(AssertionError):
            connection.connect(("127.0.0.1", 5432))


def test_pool_connection_factory_is_denied_before_workers_start():
    pool = ConnectionPool(open=False)
    try:
        assert pool.closed
        with pytest.raises(AssertionError):
            pool.connection_class.connect("host=127.0.0.1 dbname=ipfs")
    finally:
        pool.close()
