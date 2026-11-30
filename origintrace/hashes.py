"""Small, dependency-free hashes used by the evidence layer.

Favicon comparison has two audiences:

* the tool itself compares the exact bytes, which is the strongest signal;
* bug-bounty platforms and Shodan expose the MurmurHash3 favicon value, which
  lets a finding be pivoted into a search without re-downloading the icon.

``mmh3`` is a tiny dependency, but adding it just for one hash would violate the
"three runtime dependencies" promise. The x86 32-bit MurmurHash3 implementation
below is the published algorithm and is pinned by tests with known vectors.
"""

from __future__ import annotations

import base64
import hashlib

_MASK32 = 0xFFFFFFFF
_C1 = 0xCC9E2D51
_C2 = 0x1B873593


def _rotl32(value: int, count: int) -> int:
    return ((value << count) | (value >> (32 - count))) & _MASK32


def mmh3_32(data: bytes, seed: int = 0) -> int:
    """Return the signed 32-bit MurmurHash3 of ``data``.

    The signed form matches the ``mmh3`` library and the value Shodan publishes
    once the favicon has been base64-encoded. Python's bit operations are
    unsigned, so the conversion happens once at the end.
    """
    raw = bytes(data or b"")
    length = len(raw)
    h1 = seed & _MASK32

    rounded = length & ~0x3
    for offset in range(0, rounded, 4):
        k1 = int.from_bytes(raw[offset:offset + 4], "little")
        k1 = (k1 * _C1) & _MASK32
        k1 = _rotl32(k1, 15)
        k1 = (k1 * _C2) & _MASK32
        h1 ^= k1
        h1 = _rotl32(h1, 13)
        h1 = (h1 * 5 + 0xE6546B64) & _MASK32

    tail = raw[rounded:]
    k1 = 0
    if len(tail) == 3:
        k1 ^= tail[2] << 16
    if len(tail) >= 2:
        k1 ^= tail[1] << 8
    if len(tail) >= 1:
        k1 ^= tail[0]
        k1 = (k1 * _C1) & _MASK32
        k1 = _rotl32(k1, 15)
        k1 = (k1 * _C2) & _MASK32
        h1 ^= k1

    h1 ^= length
    h1 ^= h1 >> 16
    h1 = (h1 * 0x85EBCA6B) & _MASK32
    h1 ^= h1 >> 13
    h1 = (h1 * 0xC2B2AE35) & _MASK32
    h1 ^= h1 >> 16

    return h1 - 0x100000000 if h1 & 0x80000000 else h1


def favicon_hash(content: bytes) -> str:
    """Shodan-compatible favicon hash used for report pivots.

    Shodan hashes the base64-encoded icon (RFC 2045 line wrapping), not the raw
    bytes. ``base64.encodebytes`` matches that encoding exactly.
    """
    encoded = base64.encodebytes(bytes(content or b""))
    return str(mmh3_32(encoded, 0))


def short_sha256(content: bytes, length: int = 16) -> str:
    """Short content digest used by the existing favicon and body checks."""
    return hashlib.sha256(bytes(content or b"")).hexdigest()[:length]
