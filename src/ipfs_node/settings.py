"""Environment-driven configuration for an IPFS node."""

from __future__ import annotations

import os
import re
import stat
from dataclasses import dataclass, field
from pathlib import Path
from typing import Mapping

CHUNK_SIZE = 262_144
MAX_FILE_BYTES = 8 * 1024 * 1024
MAX_MULTIPART_BYTES = MAX_FILE_BYTES + 64 * 1024
MAX_MANIFEST_BYTES = 16 * 1024
MAX_MANIFEST_CHUNKS = 32


@dataclass(frozen=True)
class NodeSettings:
    peer_url: str | None
    self_url: str | None = None
    registry_url: str | None = None
    max_file_bytes: int = MAX_FILE_BYTES
    max_multipart_bytes: int = MAX_MULTIPART_BYTES
    max_block_bytes: int = CHUNK_SIZE
    max_manifest_bytes: int = MAX_MANIFEST_BYTES
    max_manifest_chunks: int = MAX_MANIFEST_CHUNKS
    user_body_timeout: float = 15.0
    internal_body_timeout: float = 5.0
    pool_timeout: float = 0.5
    connect_timeout: float = 1.0
    read_timeout: float = 2.0
    write_timeout: float = 2.0
    max_attempts: int = 3
    retry_delays: tuple[float, ...] = (0.1, 0.3)
    retry_after: float = 1.0
    peer_budget: float = 30.0
    user_slots: int = 2
    internal_slots: int = 4

    @classmethod
    def from_env(cls) -> "NodeSettings":
        peer = os.getenv("IPFS_PEER") or None
        if peer is not None:
            peer = peer.rstrip("/")
        return cls(
            peer_url=peer,
            self_url=os.getenv("IPFS_SELF_URL") or None,
            registry_url=os.getenv("IPFS_REGISTRY_URL") or None,
            peer_budget=float(os.getenv("IPFS_PEER_BUDGET", "30")),
        )


class SecretError(ValueError):
    """Secret file is missing, unsafe or malformed."""


@dataclass(frozen=True)
class Secret:
    """A password that never appears in reprs or formatted messages."""

    _value: str = field(repr=False)

    def __post_init__(self) -> None:
        if not isinstance(self._value, str):
            raise SecretError("secret must be a string")
        if not self._value or self._value.strip() != self._value:
            raise SecretError("secret must be non-empty and have no outer whitespace")
        if any(character in self._value for character in "\x00\r\n"):
            raise SecretError("secret must be a single line without NUL bytes")
        if len(self._value) < 16:
            raise SecretError("secret is too short")

    def reveal(self) -> str:
        """Return the value at the explicit point where a driver needs it."""
        return self._value

    def __repr__(self) -> str:
        return "Secret(***)"

    __str__ = __repr__


def read_secret_file(path: str | Path, *, max_bytes: int = 4096) -> Secret:
    """Read a regular, non-writable-by-others single-line secret file."""
    source = Path(path)
    try:
        info = source.lstat()
    except OSError as exc:
        raise SecretError(f"secret file is not accessible: {source}") from exc
    if stat.S_ISLNK(info.st_mode):
        raise SecretError(f"secret file must not be a symlink: {source}")
    if not stat.S_ISREG(info.st_mode):
        raise SecretError(f"secret path is not a regular file: {source}")
    if stat.S_IMODE(info.st_mode) & 0o022:
        raise SecretError(f"secret file is writable by group or others: {source}")
    try:
        with source.open("rb") as stream:
            raw = stream.read(max_bytes + 1)
    except OSError as exc:
        raise SecretError(f"secret file is not readable: {source}") from exc
    if len(raw) > max_bytes:
        raise SecretError(f"secret file exceeds {max_bytes} bytes: {source}")
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise SecretError(f"secret file is not valid UTF-8: {source}") from exc
    value = text.rstrip("\r\n")
    return Secret(value)


@dataclass(frozen=True)
class DatabaseSettings:
    """PostgreSQL connection and pool limits, independent of HTTP timeouts.

    ``password`` is a :class:`Secret`: constructing settings does not connect
    anywhere, and a repr of these settings never contains the value.
    """

    password: Secret = field(repr=False)
    host: str = "postgres1"
    port: int = 5432
    dbname: str = "ipfs"
    user: str = "ipfs_node1"
    sslmode: str = "disable"
    min_size: int = 1
    max_size: int = 8
    max_waiting: int = 8
    acquire_timeout: float = 0.5
    connect_timeout: float = 2.0
    statement_timeout_ms: int = 1000
    lock_timeout_ms: int = 500
    idle_in_transaction_timeout_ms: int = 5000
    startup_timeout: float = 10.0
    reconnect_timeout: float = 10.0
    application_name: str = "ipfs-node"

    def __post_init__(self) -> None:
        if not isinstance(self.password, Secret):
            raise TypeError("password must be Secret")
        if not isinstance(self.host, str) or not re.fullmatch(
            r"[A-Za-z0-9_.:-]{1,255}", self.host
        ):
            raise ValueError("invalid database host")
        if type(self.port) is not int or not 1 <= self.port <= 65535:
            raise ValueError("database port is out of range")
        for name, value in (("dbname", self.dbname), ("user", self.user)):
            if not isinstance(value, str) or re.fullmatch(
                r"[a-z_][a-z0-9_]{0,62}", value
            ) is None:
                raise ValueError(f"invalid database {name}")
        if self.sslmode not in {
            "disable", "allow", "prefer", "require", "verify-ca", "verify-full"
        }:
            raise ValueError("invalid database sslmode")
        if type(self.min_size) is not int or not 1 <= self.min_size <= 8:
            raise ValueError("database min_size must be in 1..8")
        if type(self.max_size) is not int or not self.min_size <= self.max_size <= 8:
            raise ValueError("database max_size must be in min_size..8")
        if type(self.max_waiting) is not int or not 0 <= self.max_waiting <= 8:
            raise ValueError("database max_waiting must be in 0..8")
        for name, value, maximum in (
            ("acquire_timeout", self.acquire_timeout, 60.0),
            ("connect_timeout", self.connect_timeout, 60.0),
            ("startup_timeout", self.startup_timeout, 300.0),
            ("reconnect_timeout", self.reconnect_timeout, 300.0),
        ):
            if isinstance(value, bool) or not isinstance(value, (int, float)) or not 0 < value <= maximum:
                raise ValueError(f"database {name} is out of range")
        for name, value in (
            ("statement_timeout_ms", self.statement_timeout_ms),
            ("lock_timeout_ms", self.lock_timeout_ms),
            ("idle_in_transaction_timeout_ms", self.idle_in_transaction_timeout_ms),
        ):
            if type(value) is not int or not 1 <= value <= 300_000:
                raise ValueError(f"database {name} is out of range")
        if not isinstance(self.application_name, str) or re.fullmatch(
            r"[A-Za-z0-9_.-]{1,63}", self.application_name
        ) is None:
            raise ValueError("invalid database application_name")

    @classmethod
    def from_env(cls, env: Mapping[str, str] | None = None) -> "DatabaseSettings":
        """Build settings from IPFS_DB_* variables, reading the secret file.

        The password value itself is never accepted from an environment
        variable: only ``IPFS_DB_PASSWORD_FILE`` is supported.
        """
        source = os.environ if env is None else env
        secret_path = source.get("IPFS_DB_PASSWORD_FILE")
        if not secret_path:
            raise SecretError("IPFS_DB_PASSWORD_FILE is required")
        return cls(
            password=read_secret_file(secret_path),
            host=source.get("IPFS_DB_HOST", "postgres1"),
            port=int(source.get("IPFS_DB_PORT", "5432")),
            dbname=source.get("IPFS_DB_NAME", "ipfs"),
            user=source.get("IPFS_DB_USER", "ipfs_node1"),
            sslmode=source.get("IPFS_DB_SSLMODE", "disable"),
            min_size=int(source.get("IPFS_DB_MIN_SIZE", "1")),
            max_size=int(source.get("IPFS_DB_MAX_SIZE", "8")),
            max_waiting=int(source.get("IPFS_DB_MAX_WAITING", "8")),
            acquire_timeout=float(source.get("IPFS_DB_ACQUIRE_TIMEOUT", "0.5")),
            connect_timeout=float(source.get("IPFS_DB_CONNECT_TIMEOUT", "2")),
            statement_timeout_ms=int(source.get("IPFS_DB_STATEMENT_TIMEOUT_MS", "1000")),
            lock_timeout_ms=int(source.get("IPFS_DB_LOCK_TIMEOUT_MS", "500")),
            idle_in_transaction_timeout_ms=int(
                source.get("IPFS_DB_IDLE_TRANSACTION_TIMEOUT_MS", "5000")
            ),
            startup_timeout=float(source.get("IPFS_DB_STARTUP_TIMEOUT", "10")),
            reconnect_timeout=float(source.get("IPFS_DB_RECONNECT_TIMEOUT", "10")),
            application_name=source.get("IPFS_DB_APPLICATION_NAME", "ipfs-node"),
        )
