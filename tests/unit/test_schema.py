"""Unit tests for schema-related safety checks that need no database."""

from __future__ import annotations

import pytest

from ipfs_node.storage import _verify_table_access, verify_reliability_settings
from ipfs_node.storage_errors import StorageInternalError

SAFE = {
    "fsync": "on",
    "full_page_writes": "on",
    "synchronous_commit": "on",
    "default_transaction_read_only": "off",
}


class Result:
    def __init__(self, value: str | bool) -> None:
        self.value = value

    def fetchone(self):
        return (self.value,)


class SettingsConnection:
    def __init__(self, values: dict[str, str]) -> None:
        self.values = values

    def execute(self, query: str):
        return Result(self.values[query.split()[-1]])


def test_safe_durability_settings_pass() -> None:
    verify_reliability_settings(SettingsConnection(SAFE))  # type: ignore[arg-type]


@pytest.mark.parametrize(
    "name, value",
    [
        ("fsync", "off"),
        ("full_page_writes", "off"),
        ("synchronous_commit", "off"),
        ("default_transaction_read_only", "on"),
    ],
)
def test_weakened_durability_settings_are_rejected(name: str, value: str) -> None:
    settings = dict(SAFE)
    settings[name] = value
    with pytest.raises(StorageInternalError):
        verify_reliability_settings(SettingsConnection(settings))  # type: ignore[arg-type]


@pytest.mark.parametrize("missing", ["SELECT", "INSERT", "UPDATE", "DELETE", None])
def test_startup_requires_every_table_privilege_not_just_any(missing: str | None) -> None:
    observed = []
    class PrivilegesConnection:
        def execute(self, query: str, params: tuple) -> object:
            assert query == "SELECT has_table_privilege(current_user, %s, %s)"
            table, privilege = params
            assert table == "ipfs.blocks" and "," not in privilege
            observed.append(privilege)
            return Result(privilege != missing)
    if missing is None:
        _verify_table_access(PrivilegesConnection(), "ipfs.blocks")
        assert observed == ["SELECT", "INSERT", "UPDATE", "DELETE"]
    else:
        with pytest.raises(StorageInternalError):
            _verify_table_access(PrivilegesConnection(), "ipfs.blocks")
        assert missing in observed
