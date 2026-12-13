"""Deterministic in-memory PPM image generation."""

from __future__ import annotations

import hashlib
import random

WIDTH = 640
HEIGHT = 480


def generate_ppm(seed: int, width: int = WIDTH, height: int = HEIGHT) -> bytes:
    """Build a P6 PPM whose pixels are fully determined by ``seed``."""
    header = f"P6\n{width} {height}\n255\n".encode("ascii")
    pixels = random.Random(seed).randbytes(width * height * 3)
    return header + pixels


def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()
