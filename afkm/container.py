"""Binary AFKM container: header (magic, epoch, count, Merkle root) + segments."""
import struct
from collections.abc import Callable, Iterator
from typing import BinaryIO

from crypto import SEGMENT_SIZE, decrypt_segment, encrypt_segment
from merkle import leaf_hash, merkle_root, root_from_leaf_hashes

MAGIC = b"AFKM1\x00"
_HEADER = struct.Struct(">6sII32s")
NONCE_LEN = 12
MAX_SEGMENT = 1 << 26  # refuse absurd lengths from an untrusted file (64 MiB)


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


# --- Streaming API: memory use is O(one segment), whatever the file size ---


def write_stream(src: BinaryIO, dst: BinaryIO, key: bytes, epoch: int, size: int,
                 segment_size: int = SEGMENT_SIZE) -> bytes:
    """Encrypt `size` bytes read from `src` into `dst` (seekable). Returns the Merkle root.

    The segment count is part of the authenticated data, so it is derived from
    `size` up front; the Merkle root is only known at the end and patched into the header.
    """
    total = max(1, -(-size // segment_size))
    dst.write(_HEADER.pack(MAGIC, epoch, total, bytes(32)))
    leaves: list[bytes] = []
    for i in range(total):
        want = min(segment_size, size - i * segment_size)
        chunk = src.read(want)
        if len(chunk) != want:
            raise ValueError("Source file changed while reading")
        nonce, ct = encrypt_segment(key, i, total, chunk)
        dst.write(nonce + struct.pack(">I", len(ct)) + ct)
        leaves.append(leaf_hash(nonce + ct))
    if src.read(1):
        raise ValueError("Source file changed while reading")
    mroot = root_from_leaf_hashes(leaves)
    dst.seek(0)
    dst.write(_HEADER.pack(MAGIC, epoch, total, mroot))
    return mroot


def _read_header(src: BinaryIO) -> tuple[int, int, bytes]:
    head = src.read(_HEADER.size)
    if len(head) < _HEADER.size:
        raise ValueError("Truncated AFKM container")
    magic, epoch, count, mroot = _HEADER.unpack(head)
    if magic != MAGIC:
        raise ValueError("Not an AFKM container")
    return epoch, count, mroot


def _iter_segments(src: BinaryIO, count: int) -> Iterator[tuple[bytes, bytes]]:
    for _ in range(count):
        head = src.read(NONCE_LEN + 4)
        if len(head) < NONCE_LEN + 4:
            raise ValueError("Truncated AFKM container")
        (length,) = struct.unpack(">I", head[NONCE_LEN:])
        if length > MAX_SEGMENT:
            raise ValueError("Segment too large")
        ct = src.read(length)
        if len(ct) != length:
            raise ValueError("Truncated AFKM container")
        yield head[:NONCE_LEN], ct


def verify_stream(src: BinaryIO) -> tuple[int, int]:
    """Pass 1 (no key needed): check structure and Merkle root. Returns (epoch, count)."""
    src.seek(0)
    epoch, count, mroot = _read_header(src)
    leaves = [leaf_hash(nc + ct) for nc, ct in _iter_segments(src, count)]
    if src.read(1):
        raise ValueError("Trailing data in AFKM container")
    if root_from_leaf_hashes(leaves) != mroot:
        raise ValueError("Merkle verification failed")
    return epoch, count


def decrypt_stream(src: BinaryIO, dst: BinaryIO, key_for_epoch: Callable[[int], bytes]) -> None:
    """Verify the Merkle root first, then decrypt segment by segment.

    Raises InvalidTag if a segment fails authentication; `dst` may then hold
    partial output, so callers should write to a temporary file.
    """
    epoch, count = verify_stream(src)
    key = key_for_epoch(epoch)
    src.seek(_HEADER.size)
    dst.writelines(decrypt_segment(key, i, count, nonce, ct) for i, (nonce, ct) in enumerate(_iter_segments(src, count)))
