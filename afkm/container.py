"""Binary AFKM container: header (magic, epoch, count, Merkle root) + segments."""
import struct

from merkle import merkle_root

MAGIC = b"AFKM1\x00"
_HEADER = struct.Struct(">6sII32s")
NONCE_LEN = 12


def _commit(segments: list[tuple[bytes, bytes]]) -> bytes:
    return merkle_root([nc + ct for nc, ct in segments])


def pack(epoch: int, segments: list[tuple[bytes, bytes]]) -> bytes:
    parts = [_HEADER.pack(MAGIC, epoch, len(segments), _commit(segments))]
    for nonce, ct in segments:
        parts.append(nonce + struct.pack(">I", len(ct)) + ct)
    return b"".join(parts)


def unpack(blob: bytes) -> tuple[int, list[tuple[bytes, bytes]]]:
    """Parse and check the Merkle root (no key needed). Raises ValueError."""
    if len(blob) < _HEADER.size:
        raise ValueError("Truncated AFKM container")
    magic, epoch, count, mroot = _HEADER.unpack_from(blob)
    if magic != MAGIC:
        raise ValueError("Not an AFKM container")
    pos = _HEADER.size
    segments: list[tuple[bytes, bytes]] = []
    for _ in range(count):
        if pos + NONCE_LEN + 4 > len(blob):
            raise ValueError("Truncated AFKM container")
        nonce = blob[pos:pos + NONCE_LEN]
        (length,) = struct.unpack_from(">I", blob, pos + NONCE_LEN)
        pos += NONCE_LEN + 4
        if pos + length > len(blob):
            raise ValueError("Truncated AFKM container")
        segments.append((nonce, blob[pos:pos + length]))
        pos += length
    if pos != len(blob):
        raise ValueError("Trailing data in AFKM container")
    if _commit(segments) != mroot:
        raise ValueError("Merkle verification failed")
    return epoch, segments
