"""Unit tests must never contact real network services or Docker."""

from __future__ import annotations

import socket
import subprocess

import psycopg
import pytest


@pytest.fixture(autouse=True)
def prohibit_external_services(monkeypatch):
    def deny(*args, **kwargs):
        raise AssertionError("unit tests must not use real network connections or subprocesses")

    monkeypatch.setattr(socket.socket, "connect", deny)
    monkeypatch.setattr(socket.socket, "connect_ex", deny)
    monkeypatch.setattr(subprocess, "Popen", deny)
    # libpq is a native library, so a Python socket hook alone cannot stop it.
    # Block both the driver entry point and the connection factory used by the
    # pool, before any pool worker can attempt a real handshake.
    monkeypatch.setattr(psycopg, "connect", deny)
    monkeypatch.setattr(psycopg.Connection, "connect", classmethod(lambda cls, *a, **k: deny()))
    monkeypatch.setattr(psycopg.AsyncConnection, "connect", classmethod(lambda cls, *a, **k: deny()))
