"""Environment-driven configuration for the uploader."""

from __future__ import annotations

import os
from dataclasses import dataclass


@dataclass(frozen=True)
class UploaderSettings:
    node_url: str
    pool_timeout: float = 0.5
    connect_timeout: float = 1.0
    write_timeout: float = 2.0
    read_timeout: float = 60.0
    generation_slots: int = 1

    @classmethod
    def from_env(cls) -> "UploaderSettings":
        return cls(node_url=(os.getenv("IPFS_NODE_URL") or "http://127.0.0.1:8001").rstrip("/"))
