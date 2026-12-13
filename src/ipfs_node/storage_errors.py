"""Storage exceptions independent of the HTTP and database layers."""

from __future__ import annotations


class StorageError(Exception):
    """Base class for storage-layer failures."""


class MissingObject(StorageError, FileNotFoundError):
    """Object is absent from local storage."""


class CorruptObject(StorageError, ValueError):
    """Object exists locally but its bytes fail validation."""


class ConflictObject(StorageError, ValueError):
    """Manifest was published without a complete set of valid chunks."""


class StorageUnavailable(StorageError, RuntimeError):
    """The database cannot currently serve the operation; retry may help."""


class StorageInternalError(StorageError, RuntimeError):
    """Configuration, schema, permissions, SQL or an unknown storage failure."""
