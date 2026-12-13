"""Unit tests for database settings and secret-file handling."""

from __future__ import annotations

import os

import pytest

from ipfs_node.settings import (
    DatabaseSettings,
    NodeSettings,
    Secret,
    SecretError,
    read_secret_file,
)

PASSWORD = "s" * 40


def make_settings(**overrides) -> DatabaseSettings:
    values = {"password": Secret(PASSWORD)}
    values.update(overrides)
    return DatabaseSettings(**values)


def test_defaults_match_design_and_do_not_contain_secret() -> None:
    settings = make_settings()
    assert (settings.min_size, settings.max_size, settings.max_waiting) == (1, 8, 8)
    assert settings.acquire_timeout == 0.5
    assert settings.connect_timeout == 2.0
    assert settings.statement_timeout_ms == 1000
    assert settings.lock_timeout_ms == 500
    assert settings.idle_in_transaction_timeout_ms == 5000
    assert settings.startup_timeout == 10.0
    assert settings.reconnect_timeout == 10.0
    assert PASSWORD not in repr(settings)
    assert PASSWORD not in str(settings)
    assert PASSWORD not in repr(settings.password)
    assert settings.password.reveal() == PASSWORD


def test_db_timeouts_are_independent_from_http_timeouts() -> None:
    node = NodeSettings(
        peer_url=None, user_body_timeout=0.01,
        internal_body_timeout=0.02, connect_timeout=0.03,
    )
    database = make_settings(statement_timeout_ms=1234, lock_timeout_ms=4321)
    assert node.user_body_timeout == 0.01
    assert node.connect_timeout == 0.03
    assert database.statement_timeout_ms == 1234
    assert database.lock_timeout_ms == 4321
    assert not hasattr(node, "statement_timeout_ms")


@pytest.mark.parametrize("value", ["", "short", " has-space", "has-space ", "a\nb", "a\x00b"])
def test_secret_rejects_unsafe_values(value: str) -> None:
    with pytest.raises(SecretError):
        Secret(value)


def test_secret_file_reads_and_strips_newline(tmp_path) -> None:
    path = tmp_path / "password"
    path.write_text(PASSWORD + "\n", encoding="utf-8")
    os.chmod(path, 0o600)
    secret = read_secret_file(path)
    assert secret.reveal() == PASSWORD
    assert PASSWORD not in repr(secret)


def test_secret_file_accepts_world_readable_but_not_writable(tmp_path) -> None:
    path = tmp_path / "password"
    path.write_text(PASSWORD, encoding="utf-8")
    os.chmod(path, 0o444)
    assert read_secret_file(path).reveal() == PASSWORD
    os.chmod(path, 0o664)
    with pytest.raises(SecretError):
        read_secret_file(path)


def test_secret_file_rejects_missing_directory_and_symlink(tmp_path) -> None:
    with pytest.raises(SecretError):
        read_secret_file(tmp_path / "missing")
    with pytest.raises(SecretError):
        read_secret_file(tmp_path)
    target = tmp_path / "target"
    target.write_text(PASSWORD, encoding="utf-8")
    os.chmod(target, 0o600)
    link = tmp_path / "link"
    link.symlink_to(target)
    with pytest.raises(SecretError):
        read_secret_file(link)


def test_secret_file_rejects_empty_oversized_and_invalid_utf8(tmp_path) -> None:
    empty = tmp_path / "empty"
    empty.write_text("\n", encoding="utf-8")
    os.chmod(empty, 0o600)
    with pytest.raises(SecretError):
        read_secret_file(empty)

    big = tmp_path / "big"
    big.write_text("x" * 100, encoding="utf-8")
    os.chmod(big, 0o600)
    with pytest.raises(SecretError):
        read_secret_file(big, max_bytes=20)

    binary = tmp_path / "binary"
    binary.write_bytes(b"\xff\xfe" * 20)
    os.chmod(binary, 0o600)
    with pytest.raises(SecretError):
        read_secret_file(binary)


def test_from_env_reads_secret_file_and_overrides(tmp_path) -> None:
    path = tmp_path / "password"
    path.write_text(PASSWORD, encoding="utf-8")
    os.chmod(path, 0o600)
    settings = DatabaseSettings.from_env(
        {
            "IPFS_DB_PASSWORD_FILE": str(path),
            "IPFS_DB_HOST": "postgres2",
            "IPFS_DB_PORT": "6543",
            "IPFS_DB_NAME": "ipfs",
            "IPFS_DB_USER": "ipfs_node2",
            "IPFS_DB_MAX_SIZE": "4",
            "IPFS_DB_STATEMENT_TIMEOUT_MS": "777",
        }
    )
    assert settings.host == "postgres2"
    assert settings.port == 6543
    assert settings.user == "ipfs_node2"
    assert settings.max_size == 4
    assert settings.statement_timeout_ms == 777
    assert settings.password.reveal() == PASSWORD


def test_from_env_requires_secret_file_and_ignores_plain_password(tmp_path) -> None:
    with pytest.raises(SecretError):
        DatabaseSettings.from_env({})
    with pytest.raises(SecretError):
        DatabaseSettings.from_env({"IPFS_DB_PASSWORD": PASSWORD})


@pytest.mark.parametrize(
    "overrides",
    [
        {"min_size": 0},
        {"max_size": 9},
        {"min_size": 5, "max_size": 4},
        {"max_waiting": 9},
        {"statement_timeout_ms": 0},
        {"lock_timeout_ms": 0},
        {"idle_in_transaction_timeout_ms": 0},
        {"startup_timeout": 0},
        {"reconnect_timeout": 0},
        {"acquire_timeout": 0},
        {"user": "bad user"},
        {"dbname": "Bad"},
        {"sslmode": "bogus"},
        {"application_name": "bad name"},
    ],
)
def test_invalid_settings_are_rejected(overrides) -> None:
    with pytest.raises(ValueError):
        make_settings(**overrides)
